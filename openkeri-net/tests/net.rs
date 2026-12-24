//! Roadmap row K13 over sockets: this crate's client against this crate's
//! servers, on the loopback address. The HTTP form itself is tested against
//! keripy's text in the core crate (`tests/k13.rs`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::http::{self, Introduced, Request, Response};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::notice::{self, Standing};
use openkeri::routed::Heading;
use openkeri::watch::Watcher;
use openkeri::witness::{self, Answer, Promulgation, Visit, Witness};
use openkeri_net::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use openkeri_net::rustls::{RootCertStore, ServerConfig};
use openkeri_net::{serve, tcp, Client, Handler, WatcherHost, WitnessHost};
use tokio::net::TcpListener;

// A certificate for `localhost` and 127.0.0.1, signed by itself, and its key. Both were made
// for these tests and guard nothing.
const CERTIFICATE: &[u8] = include_bytes!("data/localhost.cert.der");
const KEY: &[u8] = include_bytes!("data/localhost.key.der");

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses
            .iter()
            .map(|n| witness_key(*n).public_key())
            .collect(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

/// Signs a query as an asker whose key does not rotate.
fn asker(query: Event) -> Message {
    let key = witness_key(50);
    let mut message = Message::new(query.clone(), vec![]);
    message
        .receipts
        .push((key.public_key(), key.sign(&query.raw)));
    message
}

fn client() -> Client {
    Client::new().timeout(Duration::from_secs(5))
}

/// How a witness in these tests is reached.
#[derive(Clone, Copy, PartialEq)]
enum Over {
    Http,
    Https,
    Tcp,
}

/// A witness that is being served on the loopback address.
struct Served {
    host: WitnessHost,
    pre: String,
    url: String,
}

impl Served {
    /// Starts a witness on a port the system picks. It signs for its own URL.
    async fn start(n: u8, over: Over, client: Client, fanout: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (scheme, url) = match over {
            Over::Http => ("http", format!("http://127.0.0.1:{port}/")),
            Over::Https => ("https", format!("https://127.0.0.1:{port}/")),
            Over::Tcp => ("tcp", format!("tcp://127.0.0.1:{port}")),
        };
        let witness = Witness::new(witness_key(n)).unwrap();
        let pre = witness.pre().to_string();
        let host = WitnessHost::with_fanout(witness, Endpoints::new(), client, fanout);
        let handler: Arc<dyn Handler> = Arc::new(host.clone());
        match over {
            Over::Http => drop(tokio::spawn(serve(listener, handler, None))),
            Over::Https => drop(tokio::spawn(serve(listener, handler, Some(tls())))),
            Over::Tcp => drop(tokio::spawn(tcp::serve(listener, handler))),
        }
        let served = Self { host, pre, url };
        let location = served.location(scheme);
        served.host.with(|witness, endpoints| {
            endpoints.process(&location, &witness.log).unwrap();
        });
        served
    }

    /// The witness's own signed reply that gives its URL.
    fn location(&self, scheme: &str) -> Message {
        let heading = Heading {
            sender: &self.pre,
            dt: &openkeri_net::now(),
            route: "",
        };
        let reply =
            Endpoints::location_reply(heading, &self.pre, scheme, &self.url, Format::V1).unwrap();
        let signature = self
            .host
            .with(|witness, _| witness.sign(&reply.raw).unwrap());
        let mut message = Message::new(reply, vec![]);
        message.receipts.push((self.pre.clone(), signature));
        message
    }

    fn receipts(&self, pre: &str, sn: u128) -> u64 {
        self.host.with(|witness, _| {
            witness::tally(&witness.log, pre, sn)
                .unwrap()
                .map(|tally| tally.receipts)
                .unwrap_or(0)
        })
    }
}

fn tls() -> Arc<ServerConfig> {
    let provider = Arc::new(openkeri_net::rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(CERTIFICATE.to_vec())], key)
        .unwrap();
    Arc::new(config)
}

/// A client that trusts the test certificate and nothing else.
fn trusting() -> Client {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CERTIFICATE.to_vec()))
        .unwrap();
    Client::with_roots(roots).timeout(Duration::from_secs(5))
}

/// Waits until a condition holds, for a few seconds at most.
async fn until(mut holds: impl FnMut() -> bool) {
    for _ in 0..200 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the condition did not come to hold in five seconds");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_controller_finds_its_witnesses_and_gathers_their_receipts() {
    let client = client();
    let mut witnesses = Vec::new();
    for n in 0..3 {
        // A fanout of none: the receipts spread by the controller's round-robin alone.
        witnesses.push(Served::start(n, Over::Http, client.clone(), 0).await);
    }
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);

    // The controller knows each witness by an introduction: a URL. What comes back from the
    // URL is the witness's signed word for where it is.
    for served in &witnesses {
        let oobi = Oobi::parse(&format!("{}oobi/{}/controller", served.url, served.pre)).unwrap();
        let found = client.introduce(&oobi, &mut log, &mut endpoints).await;
        let Introduced::Endpoints(found) = found.unwrap() else {
            panic!("the witness answers with its endpoints")
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, served.url);
    }

    let mut round =
        Promulgation::start(&mut log, signed(icp.clone(), &signer(1)), Source::Local).unwrap();
    let made = client
        .promulgate(&mut round, &mut log, &endpoints)
        .await
        .unwrap();
    assert_eq!(made, 5);
    assert!(round.witnessed());
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().unwrap().receipts, 3);
    for served in &witnesses {
        assert_eq!(served.receipts(&pre, 0), 3);
    }

    // Anyone can now ask a witness for the log, for the receipts and for the key state, and
    // verify each.
    let url = &witnesses[1].url;
    let mut validator = Log::new();
    for message in client.log(url, &pre, None).await.unwrap() {
        validator.receive(message, Source::Remote).unwrap();
    }
    assert_eq!(
        witness::tally(&validator, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );
    let receipts = client.receipts(url, &pre, 0).await.unwrap().unwrap();
    assert_eq!(receipts.witness_signatures.len(), 3);
    assert_eq!(client.receipts(url, &pre, 7).await.unwrap(), None);
    let state = client
        .key_state(url, &pre, &witnesses[1].pre, &validator, asker)
        .await
        .unwrap();
    assert_eq!(state.sn, 0);
    assert_eq!(notice::compare(&state, &validator).unwrap(), Standing::Same);
    assert!(client
        .key_state(url, &pre, &witnesses[0].pre, &validator, asker)
        .await
        .is_err());
    assert!(client
        .log(url, &signer(9).public_key(), None)
        .await
        .is_err());

    // The introduction for the identifier itself, asked of one witness, proves all three.
    let oobi = Oobi::parse(&format!("{url}oobi/{pre}/witness")).unwrap();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    // The witness holds only its own URL until the others' reach it.
    for served in &witnesses {
        client
            .post(url, &served.location("http"), None)
            .await
            .unwrap();
    }
    let found = client.introduce(&oobi, &mut log, &mut endpoints).await;
    let Introduced::Endpoints(found) = found.unwrap() else {
        panic!("the witness answers with the endpoints")
    };
    assert_eq!(found.len(), 3);
    assert!(log.kel(&pre).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_that_is_down_is_silent_and_the_others_still_agree() {
    let client = client().timeout(Duration::from_secs(2));
    let mut witnesses = Vec::new();
    for n in 0..2 {
        witnesses.push(Served::start(n, Over::Http, client.clone(), 0).await);
    }
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);
    for served in &witnesses {
        endpoints.process(&served.location("http"), &log).unwrap();
    }
    // The third witness signed for a port where nothing listens.
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = gone.local_addr().unwrap().port();
    drop(gone);
    let third = witness_key(2);
    let third_pre = third.public_key();
    let heading = Heading {
        sender: &third_pre,
        dt: &openkeri_net::now(),
        route: "",
    };
    let url = format!("http://127.0.0.1:{port}/");
    let reply = Endpoints::location_reply(heading, &third_pre, "http", &url, Format::V1).unwrap();
    let mut location = Message::new(reply.clone(), vec![]);
    location
        .receipts
        .push((third_pre.clone(), third.sign(&reply.raw)));
    endpoints.process(&location, &log).unwrap();

    let mut round = Promulgation::start(&mut log, signed(icp, &signer(1)), Source::Local).unwrap();
    client
        .promulgate(&mut round, &mut log, &endpoints)
        .await
        .unwrap();
    assert!(round.witnessed());
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().unwrap().receipts, 2);
    for served in &witnesses {
        assert_eq!(served.receipts(&pre, 0), 2);
    }

    // A request to a port where nothing listens is an error, not a wait.
    assert!(client.fetch(&url).await.is_err());
    assert!(client.fetch("ftp://127.0.0.1:1/").await.is_err());
}

/// Four witnesses reached one way, a controller that visits each once, and the gossip that
/// leaves every witness with every receipt.
async fn gossiped(over: Over, scheme: &str, client: Client) {
    let mut witnesses = Vec::new();
    for n in 0..4 {
        witnesses.push(Served::start(n, over, client.clone(), 2).await);
    }
    // Each witness learns where the others are. Over HTTP that is posted as any message is.
    for to in &witnesses {
        for of in &witnesses {
            let location = of.location(scheme);
            if over == Over::Tcp {
                to.host.with(|witness, endpoints| {
                    endpoints.process(&location, &witness.log).unwrap();
                });
            } else {
                let response = client.post(&to.url, &location, None).await;
                assert_eq!(response.unwrap().status, 204);
            }
        }
    }
    let icp = incept(&terms(1, &[0, 1, 2, 3], 3)).unwrap();
    let pre = icp.pre().to_string();
    let message = signed(icp, &signer(1));

    // The controller visits each witness once and passes nothing on. The witnesses do the rest.
    for served in &witnesses {
        let visit = Visit {
            witness: served.pre.clone(),
            message: message.clone(),
        };
        let answer = client.visit_at(&visit, &served.url).await;
        assert!(matches!(answer, Answer::Receipt(_)), "{answer:?}");
    }
    until(|| witnesses.iter().all(|w| w.receipts(&pre, 0) == 4)).await;

    // A round with nothing new makes no visit.
    until(|| {
        witnesses
            .iter()
            .all(|w| !w.host.with(|w, _| w.gossip_due()))
    })
    .await;
    assert_eq!(witnesses[0].host.gossip().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn witnesses_gossip_their_receipts_over_connections_of_their_own() {
    gossiped(Over::Http, "http", client()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn witnesses_gossip_over_https() {
    gossiped(Over::Https, "https", trusting()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn witnesses_gossip_over_tcp() {
    gossiped(Over::Tcp, "tcp", client()).await;
}

/// A handler that answers every request with one body, and counts the requests it was given.
struct Fixed {
    content_type: &'static str,
    body: Vec<u8>,
    asked: AtomicUsize,
}

impl Fixed {
    fn new(content_type: &'static str, body: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            content_type,
            body,
            asked: AtomicUsize::new(0),
        })
    }
}

impl Handler for Fixed {
    fn request(&self, _: Request) -> Response {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut response = Response::status(200);
        response
            .headers
            .push(("Content-Type".into(), self.content_type.into()));
        response.body = self.body.clone();
        response
    }
}

/// Serves a handler over HTTP on a port the system picks, and gives its URL.
async fn served(handler: Arc<dyn Handler>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, handler, None));
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn an_introduction_that_points_elsewhere_is_followed_and_not_forever() {
    let client = client();
    let witness = Served::start(0, Over::Http, client.clone(), 0).await;
    let heading = Heading {
        sender: "",
        dt: &openkeri_net::now(),
        route: "",
    };

    // An endpoint that knows only where the witness is said to be: it answers with an unsigned
    // reply that introduces the witness at its own URL.
    let there = format!("{}oobi/{}/controller", witness.url, witness.pre);
    let reply = Oobi::reply(heading, &witness.pre, "controller", &[&there], Format::V1).unwrap();
    let pointer = Fixed::new("application/json", reply.raw.clone());
    let url = served(pointer.clone()).await;
    let oobi = Oobi::parse(&format!("{url}oobi/{}/controller", witness.pre)).unwrap();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let found = client.introduce(&oobi, &mut log, &mut endpoints).await;
    let Introduced::Endpoints(found) = found.unwrap() else {
        panic!("the witness answers with its endpoints")
    };
    // What is believed is the witness's signed word, reached through the pointer.
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].url, witness.url);
    assert_eq!(pointer.asked.load(Ordering::SeqCst), 1);

    // An endpoint that points at itself is followed a few times and then given up.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own = format!(
        "http://{}/oobi/{}",
        listener.local_addr().unwrap(),
        witness.pre
    );
    let reply = Oobi::reply(heading, &witness.pre, "controller", &[&own], Format::V1).unwrap();
    let circle = Fixed::new("application/json", reply.raw.clone());
    tokio::spawn(serve(listener, circle.clone(), None));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let refused = client
        .introduce(&Oobi::parse(&own).unwrap(), &mut log, &mut endpoints)
        .await
        .unwrap_err();
    assert!(refused.0.contains("more introductions"), "{refused}");
    assert_eq!(circle.asked.load(Ordering::SeqCst), 4);
    assert!(endpoints.locations(&witness.pre).unwrap().is_empty());

    // A witness whose URL is not known is not visited: it is silent.
    let visit = Visit {
        witness: witness.pre.clone(),
        message: signed(incept(&terms(1, &[0], 1)).unwrap(), &signer(1)),
    };
    assert_eq!(client.visit(&visit, &endpoints).await, Answer::Silent);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_over_the_limit_is_not_taken_in_either_direction() {
    let client = client();

    // A request with a body over the limit never reaches the handler. The server answers 413;
    // a client that is still sending when the connection closes may see that as an error.
    let handler = Fixed::new("application/json", b"{}".to_vec());
    let url = served(handler.clone()).await;
    let large = vec![b'x'; openkeri_net::MAX_BODY + 1];
    match client.send(&url, &http::put(&large, "/")).await {
        Ok(response) => assert_eq!(response.status, 413),
        Err(error) => assert!(!error.0.is_empty()),
    }
    assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    // At the limit it is taken.
    let most = vec![b'x'; openkeri_net::MAX_BODY];
    let response = client.send(&url, &http::put(&most, "/")).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(handler.asked.load(Ordering::SeqCst), 1);

    // An answer with a body over the limit is an error on the asking side.
    let url = served(Fixed::new("application/json", large)).await;
    let refused = client.fetch(&url).await.unwrap_err();
    assert!(refused.0.contains("body"), "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_answers_on_a_tcp_connection_and_a_quiet_connection_is_closed() {
    use tokio::io::AsyncReadExt;

    let watcher = Watcher::with_key(witness_key(9)).unwrap();
    let watcher_pre = watcher.pre().unwrap();
    let host = WatcherHost::new(watcher, Endpoints::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("tcp://{address}");
    let idle = Duration::from_millis(400);
    tokio::spawn(tcp::serve_for(listener, Arc::new(host.clone()), idle));

    // A log and a query for its key state, as one stream: the watcher takes the log and
    // answers the query on the same connection.
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let mut stream = signed(icp, &signer(1)).encode_bytes().unwrap();
    let query = asker(http::state_query(&pre, &watcher_pre, &openkeri_net::now()).unwrap());
    stream.extend(query.encode_bytes().unwrap());
    let back = tcp::exchange(&url, &stream, Duration::from_secs(5))
        .await
        .unwrap();
    let replies = Message::parse_bytes(&back).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].event.ilk(), "rpy");
    assert_eq!(replies[0].receipts[0].0, watcher_pre);
    assert!(host.with(|watcher, _| watcher.log.kel(&pre).is_some()));

    // A connection with nothing on it is closed once it has been idle for the limit.
    let mut quiet = tokio::net::TcpStream::connect(address).await.unwrap();
    let started = std::time::Instant::now();
    let mut buffer = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), quiet.read(&mut buffer)).await;
    assert_eq!(read.unwrap().unwrap(), 0);
    assert!(started.elapsed() >= idle);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_is_reached_over_https_and_only_with_a_certificate_that_is_trusted() {
    let served = Served::start(0, Over::Https, trusting(), 0).await;
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);

    let client = trusting();
    let oobi = Oobi::parse(&format!("{}oobi", served.url)).unwrap();
    let found = client.introduce(&oobi, &mut log, &mut endpoints).await;
    let Introduced::Endpoints(found) = found.unwrap() else {
        panic!("the witness answers with its endpoints")
    };
    assert_eq!(found[0].scheme, "https");
    let mut round = Promulgation::start(&mut log, signed(icp, &signer(1)), Source::Local).unwrap();
    client
        .promulgate(&mut round, &mut log, &endpoints)
        .await
        .unwrap();
    assert!(round.witnessed());
    assert_eq!(served.receipts(&pre, 0), 1);

    // A client that trusts the public roots does not trust this certificate.
    let refused = self::client().fetch(&oobi.url).await.unwrap_err();
    assert!(refused.0.contains("TLS"), "{refused}");
    // And plain HTTP is not spoken on a port that speaks TLS.
    let plain = oobi.url.replace("https://", "http://");
    assert!(self::client().fetch(&plain).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_is_reached_over_tcp_and_answers_on_the_same_connection() {
    let client = client();
    let served = Served::start(0, Over::Tcp, client.clone(), 0).await;
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);
    endpoints.process(&served.location("tcp"), &log).unwrap();

    let mut round =
        Promulgation::start(&mut log, signed(icp.clone(), &signer(1)), Source::Local).unwrap();
    client
        .promulgate(&mut round, &mut log, &endpoints)
        .await
        .unwrap();
    assert!(round.witnessed());
    assert_eq!(served.receipts(&pre, 0), 1);

    // Two events on one connection, the second in two pieces: each is receipted once it is
    // whole, and the answers come back in order.
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let next = interact(&pre, 2, ixn.said(), vec![]).unwrap();
    let mut stream = signed(ixn.clone(), &signer(1)).encode_bytes().unwrap();
    stream.extend(signed(next.clone(), &signer(1)).encode_bytes().unwrap());
    let back = tcp::exchange(&served.url, &stream, Duration::from_secs(5))
        .await
        .unwrap();
    let receipts = Message::parse_bytes(&back).unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].event.said(), ixn.said());
    assert_eq!(receipts[1].event.said(), next.said());

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let last = interact(&pre, 3, next.said(), vec![]).unwrap();
    let bytes = signed(last.clone(), &signer(1)).encode_bytes().unwrap();
    let address = served.url.trim_start_matches("tcp://");
    let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
    let (head, tail) = bytes.split_at(bytes.len() - 20);
    connection.write_all(head).await.unwrap();
    tokio::time::sleep(tcp::QUIET * 3).await;
    assert_eq!(served.receipts(&pre, 3), 0);
    connection.write_all(tail).await.unwrap();
    let mut back = vec![0u8; 4096];
    let n = connection.read(&mut back).await.unwrap();
    let receipt = Message::parse_bytes(&back[..n]).unwrap();
    assert_eq!(receipt[0].event.said(), last.said());
    assert_eq!(served.receipts(&pre, 3), 1);

    assert!(tcp::exchange("http://127.0.0.1:1/", b"", Duration::ZERO)
        .await
        .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_controller_hands_its_log_to_a_watcher_which_answers_for_it() {
    let client = client();
    let witnesses = [Served::start(0, Over::Http, client.clone(), 0).await];
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);
    endpoints
        .process(&witnesses[0].location("http"), &log)
        .unwrap();
    let mut round = Promulgation::start(&mut log, signed(icp, &signer(1)), Source::Local).unwrap();
    client
        .promulgate(&mut round, &mut log, &endpoints)
        .await
        .unwrap();

    let watcher = Watcher::with_key(witness_key(9)).unwrap();
    let watcher_pre = watcher.pre().unwrap();
    let host = WatcherHost::new(watcher, Endpoints::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, Arc::new(host.clone()), None));

    // The event with its receipts, as one stream: a copy beyond the witnesses, so that a
    // validator who asks the watcher is not cut off from the original.
    let stream = round.message().encode_bytes().unwrap();
    client.publish(&url, &stream).await.unwrap();
    assert_eq!(
        host.with(|watcher, _| witness::tally(&watcher.log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts),
        1
    );
    let state = client
        .key_state(&url, &pre, &watcher_pre, &Log::new(), asker)
        .await
        .unwrap();
    assert_eq!((state.pre.as_str(), state.sn), (pre.as_str(), 0));
    assert_eq!(client.log(&url, &pre, None).await.unwrap().len(), 1);

    // A stream that is not messages is refused, and the refusal says why.
    let refused = client.publish(&url, b"not a stream").await.unwrap_err();
    assert!(refused.0.contains("400"), "{refused}");
    let response = client.send(&url, &Request::get("/nothing")).await.unwrap();
    assert_eq!(response.status, 404);
}
