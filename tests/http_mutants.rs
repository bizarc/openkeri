//! Tests that kill the mutants of `src/http.rs` and `src/endpoint.rs` that no other test caught
//! (test plan 3.2). Each test holds the code to one behaviour that a mutant of it changes. The
//! mutants no test can catch, because they change nothing a caller can observe, are listed with
//! the reason at the end of the file.

use std::alloc::{GlobalAlloc, Layout, System};

use openkeri::endpoint::{Endpoints, Followed, Oobi, Outcome, Watched};
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message};
use openkeri::http::{self, Introduced, Request, Response, Url};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::observer::Observer;
use openkeri::registrar::{self, Registrar};
use openkeri::routed::{self, Heading};
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::watch::Watcher;
use openkeri::witness::{Answer, Visit, Witness, Witnessed};
use serde_json::{json, Value};

const NOW: &str = "2026-12-20T10:00:00.000000+00:00";

/// The allocator of this test binary: the system's, which ends the process at once when asked
/// for a block larger than any test here needs. A mutant that turns a parsing loop into one
/// that never ends, and grows its output on each turn, then fails in a moment instead of
/// taking the machine's memory.
struct Bounded;

const LARGEST: usize = 64 << 20;

unsafe impl GlobalAlloc for Bounded {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > LARGEST {
            std::process::abort();
        }
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() > LARGEST {
            std::process::abort();
        }
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > LARGEST {
            std::process::abort();
        }
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Bounded = Bounded;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A key that cannot rotate: a witness's, a watcher's, a registrar's or an asker's.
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

fn sad(value: Value) -> openkeri::said::Sad {
    value.as_object().expect("a map").clone()
}

/// A query at `route`, signed by an asker whose key does not rotate and whose log no one holds.
fn query(route: &str, q: Value) -> Message {
    let heading = Heading {
        sender: "",
        dt: NOW,
        route,
    };
    receipted(
        routed::query(heading, "", sad(q), Format::V1).unwrap(),
        &backer(50),
    )
}

fn posted(message: &Message) -> Request {
    http::post(message, None, "/").unwrap()
}

fn ilks(bytes: &[u8]) -> Vec<String> {
    Message::parse_bytes(bytes)
        .unwrap()
        .iter()
        .map(|m| m.event.ilk().to_string())
        .collect()
}

fn refusal(response: &Response, status: u16, reason: &str) {
    assert_eq!(
        (response.status, response.reason().as_str()),
        (status, reason)
    );
}

/// The signed reply by which `eid` gives its URL for `scheme`.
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

/// An inception with one witness, `backer(0)`, and that witness's receipt of it.
fn witnessed_inception(base: u8) -> (Message, Message) {
    let mut witness = Witness::new(backer(0)).unwrap();
    let icp = signed(
        incept(&terms(base, &[backer(0).public_key()], 1)).unwrap(),
        &signer(base),
    );
    let Witnessed::Receipt(receipt) = witness.witness(icp.clone(), Source::Local).unwrap() else {
        panic!("the witness signs the event")
    };
    (icp, *receipt)
}

// ---- http ----

#[test]
fn a_plus_in_a_query_value_is_a_space() {
    // The form encoding of a query (WHATWG URL, application/x-www-form-urlencoded): `+` is a space.
    let request = Request::get("/query?pre=+a+b&typ=c+%2B&sn=%41");
    assert_eq!(request.param("pre").as_deref(), Some(" a b"));
    assert_eq!(request.param("typ").as_deref(), Some("c +"));
    assert_eq!(request.param("sn").as_deref(), Some("A"));
}

#[test]
fn a_percent_sign_not_followed_by_two_hex_digits_is_kept() {
    // WHATWG URL, percent-decode: `%` then two ASCII hex digits is a byte, anything else is
    // kept as it stands. A sign is not a digit: `%+1` was read as the byte 0x01.
    let request = Request::get("/query?pre=%+1&typ=%-1&sn=%2");
    assert_eq!(request.param("pre").as_deref(), Some("% 1"));
    assert_eq!(request.param("typ").as_deref(), Some("%-1"));
    assert_eq!(request.param("sn").as_deref(), Some("%2"));
}

#[test]
fn a_port_is_decimal_digits_and_an_empty_one_is_the_schemes() {
    // RFC 3986, 3.2.3: port = *DIGIT. A sign is not a digit: `:+80` was read as port 80.
    assert!(Url::parse("http://example.com:+80/").is_err());
    assert!(Url::parse("tcp://example.com:+5631").is_err());
    // RFC 3986, 6.2.3: `http://example.com:/` is `http://example.com/`. It was refused.
    let url = Url::parse("http://example.com:/oobi").unwrap();
    assert_eq!(
        (url.host.as_str(), url.port, url.path.as_str()),
        ("example.com", 80, "/oobi")
    );
    assert_eq!(Url::parse("https://example.com:").unwrap().port, 443);
    // A `tcp` URL still states its port.
    assert!(Url::parse("tcp://example.com:").is_err());
}

#[test]
fn a_url_with_an_ipv6_host_and_no_port_takes_the_schemes_port() {
    let url = Url::parse("http://[::1]/oobi").unwrap();
    assert_eq!((url.host.as_str(), url.port), ("::1", 80));
    let url = Url::parse("https://[2001:db8::7]:5642/").unwrap();
    assert_eq!((url.host.as_str(), url.port), ("2001:db8::7", 5642));
}

#[test]
fn a_url_with_a_query_and_no_path_has_the_root_path() {
    let url = Url::parse("http://example.com?name=Wan").unwrap();
    assert_eq!(url.path, "/?name=Wan");
    assert_eq!(url.at("/oobi"), "/oobi");
}

#[test]
fn an_answer_to_an_event_that_is_not_one_receipt_leaves_the_witness_silent() {
    let icp = signed(incept(&terms(1, &[], 0)).unwrap(), &signer(1));
    let visit = Visit {
        witness: backer(0).public_key(),
        message: icp.clone(),
    };
    let echoed = Response::stream(icp.encode_bytes().unwrap());
    assert_eq!(http::answer(&visit, &echoed), Answer::Silent);
    assert_eq!(
        http::answer(&visit, &Response::stream(vec![])),
        Answer::Silent
    );
}

#[test]
fn an_answer_to_a_transaction_state_query_with_no_reply_is_refused() {
    let found = http::transaction_states(
        &Response::stream(vec![]),
        &backer(0).public_key(),
        &Log::new(),
    );
    let Err(e) = found else {
        panic!("an empty answer gives no states")
    };
    assert!(e.0.contains("one reply or two"), "{}", e.0);
}

#[test]
fn an_introduction_answered_with_an_unsigned_introduction_gives_more_to_follow() {
    let cid = backer(3).public_key();
    let heading = Heading {
        sender: "",
        dt: NOW,
        route: "",
    };
    let url = "http://127.0.0.1:5642/";
    let reply = Oobi::reply(heading, &cid, "witness", &[url], Format::V1).unwrap();
    let response = Response::stream(Message::new(reply, vec![]).encode_bytes().unwrap());
    let blind = Oobi::parse("http://127.0.0.1:5642/oobi").unwrap();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let Introduced::More(more) =
        http::introduced(&blind, &response, &mut log, &mut endpoints).unwrap()
    else {
        panic!("the answer introduces further")
    };
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].url, url);
    assert_eq!(more[0].id.as_deref(), Some(cid.as_str()));
}

#[test]
fn an_introduction_with_a_reply_that_cannot_be_checked_yet_is_refused() {
    // A location reply by a transferable identifier whose log the answer does not carry.
    let icp = incept(&terms(3, &[], 0)).unwrap();
    let eid = icp.pre().to_string();
    let heading = Heading {
        sender: &eid,
        dt: NOW,
        route: "",
    };
    let event =
        Endpoints::location_reply(heading, &eid, "http", "http://127.0.0.1:5642/", Format::V1)
            .unwrap();
    let mut reply = Message::new(event.clone(), vec![]);
    reply.endorsements.push(Endorsement {
        pre: eid.clone(),
        at: None,
        signatures: vec![signer(3).sign_indexed(&event.raw, 0)],
    });
    let response = Response::stream(reply.encode_bytes().unwrap());
    let blind = Oobi::parse("http://127.0.0.1:5642/oobi").unwrap();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let Err(e) = http::introduced(&blind, &response, &mut log, &mut endpoints) else {
        panic!("a reply that waits is not passed over")
    };
    assert!(e.0.contains("cannot be checked"), "{}", e.0);
}

/// A witness, its endpoint records and its mailbox.
struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new() -> Self {
        Self {
            witness: Witness::new(backer(0)).unwrap(),
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        }
    }

    fn answer(&mut self, request: &Request) -> Response {
        http::witness(
            &mut self.witness,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }
}

#[test]
fn a_witness_named_alone_answers_for_its_receipts_and_an_introduction_names_only_its_endpoint() {
    let mut host = Host::new();
    let own = host.witness.pre().to_string();
    let icp = signed(
        incept(&terms(1, std::slice::from_ref(&own), 1)).unwrap(),
        &signer(1),
    );
    let pre = icp.event.pre().to_string();
    let receipted = host.answer(&http::post(&icp, None, "/receipts").unwrap());
    assert_eq!(receipted.status, 200, "{}", receipted.reason());
    let located = host.answer(&posted(&location(&backer(0), "http", "http://w0.example/")));
    assert_eq!(located.status, 204, "{}", located.reason());

    // The witness is the event's only witness, and gives its receipt.
    let receipts = host.answer(&http::receipt_query(&pre, 0));
    assert_eq!(receipts.status, 200, "{}", receipts.reason());
    assert_eq!(ilks(&receipts.body), ["rct"]);

    // An introduction that names the witness carries its signed location; one that names an
    // endpoint provider that does not act in the role carries the log alone.
    let named = host.answer(&Request::get(&format!("/oobi/{pre}/witness/{own}")));
    assert_eq!(named.status, 200);
    assert!(ilks(&named.body).contains(&"rpy".to_string()));
    let stranger = backer(9).public_key();
    let other = host.answer(&Request::get(&format!("/oobi/{pre}/witness/{stranger}")));
    assert_eq!(other.status, 200);
    assert_eq!(ilks(&other.body), ["icp"]);
}

#[test]
fn a_log_query_reads_its_sequence_number_as_a_number_or_as_hex() {
    let mut host = Host::new();
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    for event in [icp, ixn] {
        let taken = host.answer(&posted(&signed(event, &signer(1))));
        assert_eq!(taken.status, 204, "{}", taken.reason());
    }
    for s in [json!(1), json!("1")] {
        let answered = host.answer(&posted(&query("logs", json!({ "i": pre, "s": s }))));
        assert_eq!(answered.status, 200, "{s}: {}", answered.reason());
        assert_eq!(ilks(&answered.body), ["ixn"], "{s}");
    }
    let past = host.answer(&posted(&query("logs", json!({ "i": pre, "s": "b" }))));
    refusal(
        &past,
        404,
        &format!("no log of {pre} is held from sequence number 11"),
    );
}

#[test]
fn an_exchange_message_on_another_route_than_forwarding_is_not_taken() {
    let heading = Heading {
        sender: &backer(5).public_key(),
        dt: NOW,
        route: "/credential/issue",
    };
    let exn = routed::exchange(
        heading,
        &backer(0).public_key(),
        None,
        sad(json!({})),
        sad(json!({})),
        Format::V1,
    )
    .unwrap();
    let mut host = Host::new();
    let answered = host.answer(&posted(&receipted(exn, &backer(5))));
    refusal(&answered, 400, "'exn' messages are not taken here");
}

#[cfg(feature = "codes")]
mod codes {
    use super::*;

    const BOUNDARY: &str = "openkeriBoundaryQ7";

    fn form(body: &str) -> Request {
        Request {
            method: "POST".into(),
            path: "/aids".into(),
            headers: vec![(
                "Content-Type".into(),
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )],
            body: body.as_bytes().to_vec(),
        }
    }

    fn part(name: &str, value: &str) -> String {
        format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )
    }

    /// A witness that requires codes, with a URL for each of `http` and `https`, and an admitted
    /// controller's inception.
    fn admitted() -> (Host, Message) {
        let mut host = Host::new();
        host.witness.codes.require(true);
        let own = host.witness.pre().to_string();
        for (scheme, url) in [
            ("http", "http://w0.example/"),
            ("https", "https://w0.example/"),
        ] {
            host.endpoints
                .process(&location(&backer(0), scheme, url), &host.witness.log)
                .unwrap();
        }
        let icp = signed(incept(&terms(1, &[own], 1)).unwrap(), &signer(1));
        host.witness.codes.admit(icp.event.pre(), NOW);
        (host, icp)
    }

    #[test]
    fn an_empty_kel_in_the_form_is_refused() {
        let (mut host, _) = admitted();
        let body = format!("{}--{BOUNDARY}--\r\n", part("kel", ""));
        refusal(&host.answer(&form(&body)), 400, "'kel' holds no event");
    }

    #[test]
    fn the_introduction_given_for_codes_is_at_the_https_url_where_there_is_one() {
        let (mut host, icp) = admitted();
        let kel = String::from_utf8(icp.encode_bytes().unwrap()).unwrap();
        let body = format!("{}--{BOUNDARY}--\r\n", part("kel", &kel));
        let answered = host.answer(&form(&body));
        assert_eq!(answered.status, 200, "{}", answered.reason());
        let json: Value = serde_json::from_slice(&answered.body).unwrap();
        let own = host.witness.pre();
        assert_eq!(
            json["oobi"],
            format!("https://w0.example/oobi/{own}/controller")
        );
    }

    #[test]
    fn what_follows_the_close_delimiter_of_a_form_is_not_read() {
        // RFC 2046, 5.1.1: the epilogue after the close delimiter is to be ignored, even where it
        // looks like another part.
        let (mut host, icp) = admitted();
        let kel = String::from_utf8(icp.encode_bytes().unwrap()).unwrap();
        let body = format!(
            "{}--{BOUNDARY}--\r\n{}--{BOUNDARY}--\r\n",
            part("kel", &kel),
            part("kel", "not a log")
        );
        let answered = host.answer(&form(&body));
        assert_eq!(answered.status, 200, "{}", answered.reason());
    }

    #[test]
    fn the_admission_port_withdraws_only_under_witnesses() {
        let mut host = Host::new();
        host.witness.codes.require(true);
        let request = Request {
            method: "DELETE".into(),
            path: "/health".into(),
            headers: vec![],
            body: vec![],
        };
        let answered = http::witness_admission(&mut host.witness, &request, &[], NOW);
        refusal(&answered, 405, "DELETE is not served at /health");
    }
}

// The observer and the registrar.

#[test]
fn an_observer_serves_proofs_only_at_a_registrys_proofs() {
    let (mut observer, mut endpoints, mut mailbox) =
        (Observer::new(), Endpoints::new(), Mailbox::new());
    for path in ["/registry/abc", "/elsewhere/proofs"] {
        let request = Request {
            method: "PUT".into(),
            path: path.into(),
            headers: vec![],
            body: b"{}".to_vec(),
        };
        let answered = http::observer(&mut observer, &mut endpoints, &mut mailbox, &request, NOW);
        refusal(&answered, 405, &format!("PUT is not served at {path}"));
    }
}

#[test]
fn an_observer_takes_key_events_and_answers_queries_on_a_direct_connection() {
    let (mut observer, mut endpoints, mut mailbox) =
        (Observer::new(), Endpoints::new(), Mailbox::new());
    let icp = signed(incept(&terms(1, &[], 0)).unwrap(), &signer(1));
    let pre = icp.event.pre().to_string();
    http::observer_stream(
        &mut observer,
        &mut endpoints,
        &mut mailbox,
        &icp.encode_bytes().unwrap(),
        NOW,
    );
    assert!(observer.log.kel(&pre).is_some());
    let back = http::observer_stream(
        &mut observer,
        &mut endpoints,
        &mut mailbox,
        &query("logs", json!({ "i": pre })).encode_bytes().unwrap(),
        NOW,
    );
    let back = Message::parse_bytes(&back).unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].event.said(), icp.event.said());
}

#[test]
fn a_receipt_posted_completes_an_event_at_an_observer_a_registrar_and_a_watcher() {
    let (icp, rct) = witnessed_inception(1);
    let pre = icp.event.pre().to_string();
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());

    let mut observer = Observer::new();
    let mut answer = |request: &Request, observer: &mut Observer| {
        http::observer(observer, &mut endpoints, &mut mailbox, request, NOW)
    };
    assert_eq!(answer(&posted(&icp), &mut observer).status, 204);
    assert!(observer.log.kel(&pre).is_none());
    assert_eq!(answer(&posted(&rct), &mut observer).status, 204);
    assert!(observer.log.kel(&pre).is_some());

    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut registrar = Registrar::new(&backer(5).public_key()).unwrap();
    let mut answer = |request: &Request, registrar: &mut Registrar| {
        http::registrar(registrar, &mut endpoints, &mut mailbox, request, NOW)
    };
    assert_eq!(answer(&posted(&icp), &mut registrar).status, 204);
    assert!(registrar.log.kel(&pre).is_none());
    assert_eq!(answer(&posted(&rct), &mut registrar).status, 204);
    assert!(registrar.log.kel(&pre).is_some());

    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut watcher = Watcher::with_key(backer(7)).unwrap();
    let mut answer = |request: &Request, watcher: &mut Watcher| {
        http::watcher(watcher, &mut endpoints, &mut mailbox, request, NOW)
    };
    assert_eq!(answer(&posted(&icp), &mut watcher).status, 204);
    assert!(watcher.log.kel(&pre).is_none());
    assert_eq!(answer(&posted(&rct), &mut watcher).status, 204);
    assert!(watcher.log.kel(&pre).is_some());
}

/// An inception whose registrar backer is `backer(n)`.
fn registered(key: u8, n: u8) -> Message {
    let block = registrar::describe(vec![("ledger", json!("example"))]).unwrap();
    let registrar = backer(n).public_key();
    let terms = Inception {
        data: vec![Seal::backer(&registrar, block["d"].as_str().unwrap())
            .unwrap()
            .to_json()],
        config: vec!["RB".into()],
        ..terms(key, &[registrar], 1)
    };
    signed(incept(&terms).unwrap(), &signer(key))
}

#[test]
fn a_registrar_registers_what_is_posted_to_it_only_where_it_backs_the_event() {
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut registrar = Registrar::new(&backer(5).public_key()).unwrap();
    let own = registrar.pre().to_string();
    let mut answer = |request: &Request, registrar: &mut Registrar| {
        http::registrar(registrar, &mut endpoints, &mut mailbox, request, NOW)
    };

    // An event that names no backer is held as any validator holds it.
    let plain = signed(incept(&terms(1, &[], 0)).unwrap(), &signer(1));
    assert_eq!(answer(&posted(&plain), &mut registrar).status, 204);
    assert!(registrar.log.kel(plain.event.pre()).is_some());
    assert!(registrar.due().is_empty());

    // An event that names it as its registrar backer is registered, and owed an entry.
    let backed = registered(3, 5);
    assert_eq!(answer(&posted(&backed), &mut registrar).status, 204);
    assert!(registrar.log.kel(backed.event.pre()).is_some());
    assert_eq!(registrar.due().len(), 1);
    assert_eq!(registrar.due()[0].pre, backed.event.pre());

    // An event that names it as a witness, and has no registrar backers, is not registered:
    // the registrar takes it as from anywhere, where a witness of an event does not take it.
    let witnessed = signed(
        incept(&terms(7, std::slice::from_ref(&own), 1)).unwrap(),
        &signer(7),
    );
    assert_eq!(answer(&posted(&witnessed), &mut registrar).status, 204);
    assert!(registrar.log.kel(witnessed.event.pre()).is_none());
    assert_eq!(registrar.due().len(), 1);
}

#[test]
fn a_registrar_answers_a_blind_introduction_with_its_own_location_and_signs_no_key_state() {
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut registrar = Registrar::new(&backer(5).public_key()).unwrap();
    endpoints
        .process(
            &location(&backer(5), "http", "http://r5.example/"),
            &registrar.log,
        )
        .unwrap();
    let mut answer = |request: &Request, registrar: &mut Registrar| {
        http::registrar(registrar, &mut endpoints, &mut mailbox, request, NOW)
    };
    let blind = answer(&Request::get("/oobi"), &mut registrar);
    assert_eq!(blind.status, 200, "{}", blind.reason());
    assert_eq!(ilks(&blind.body), ["rpy"]);

    // It holds a log, and has no key to sign the state of it with.
    let plain = signed(incept(&terms(1, &[], 0)).unwrap(), &signer(1));
    let pre = plain.event.pre().to_string();
    assert_eq!(answer(&posted(&plain), &mut registrar).status, 204);
    let state = http::state_query(&pre, registrar.pre(), NOW).unwrap();
    let asked = answer(&posted(&receipted(state, &backer(50))), &mut registrar);
    refusal(
        &asked,
        400,
        "this party has no key to sign a key state notice with",
    );
}

/// An issuer with no witnesses, and an observer that holds its log and a registry of it with
/// two credentials issued.
fn registry() -> (Observer, String, [&'static str; 2]) {
    let credentials = [
        "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B",
        "ECWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B",
    ];
    let mut observer = Observer::new();
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let mut prior = icp.said().to_string();
    observer
        .log
        .receive(signed(icp, &signer(1)), Source::Remote)
        .unwrap();
    let vcp = tel::registry_incept(&pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let mut events = vec![vcp];
    for credential in credentials {
        events.push(tel::issue(credential, &registry, NOW).unwrap());
    }
    for (n, event) in events.into_iter().enumerate() {
        let sn = n as u128 + 1;
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        let ixn = interact(&pre, sn, &prior, vec![seal]).unwrap();
        prior = ixn.said().to_string();
        observer
            .log
            .receive(signed(ixn, &signer(1)), Source::Remote)
            .unwrap();
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((sn, prior.clone()));
        observer.take(message).unwrap();
    }
    (observer, registry, credentials)
}

#[test]
fn an_observer_answers_keripys_registry_query_for_one_credential_or_all() {
    let (mut observer, registry, credentials) = registry();
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut ask = |credential: &str| {
        let q = json!({ "ri": registry, "i": credential });
        let request = posted(&query("tels", q));
        http::observer(&mut observer, &mut endpoints, &mut mailbox, &request, NOW)
    };
    let all = ask("");
    assert_eq!(all.status, 200, "{}", all.reason());
    assert_eq!(ilks(&all.body), ["vcp", "iss", "iss"]);
    let one = ask(credentials[1]);
    assert_eq!(one.status, 200, "{}", one.reason());
    let one = Message::parse_bytes(&one.body).unwrap();
    assert_eq!(one.len(), 2);
    assert_eq!(one[0].event.ilk(), "vcp");
    assert_eq!(one[1].event.pre(), credentials[1]);
}

// The watcher.

#[test]
fn a_watcher_takes_key_events_on_a_direct_connection() {
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut watcher = Watcher::with_key(backer(7)).unwrap();
    let icp = signed(incept(&terms(1, &[], 0)).unwrap(), &signer(1));
    http::watcher_stream(
        &mut watcher,
        &mut endpoints,
        &mut mailbox,
        &icp.encode_bytes().unwrap(),
        NOW,
    );
    assert!(watcher.log.kel(icp.event.pre()).is_some());
}

#[test]
fn a_watcher_holds_no_registries() {
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let mut watcher = Watcher::with_key(backer(7)).unwrap();
    let own = watcher.pre().unwrap();
    let mut answer =
        |request: &Request| http::watcher(&mut watcher, &mut endpoints, &mut mailbox, request, NOW);
    let vcp = tel::registry_incept(
        &signer(1).public_key(),
        "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
    )
    .unwrap();
    let registry = vcp.pre().to_string();
    refusal(
        &answer(&posted(&Message::new(vcp, vec![]))),
        400,
        "'vcp' messages are not taken here",
    );
    let tels = query("tels", json!({ "ri": registry, "i": "", "src": own }));
    refusal(&answer(&posted(&tels)), 400, "no registries are held here");
    let tsn = receipted(
        http::transaction_state_query(&registry, None, NOW).unwrap(),
        &backer(50),
    );
    refusal(&answer(&posted(&tsn)), 400, "no registries are held here");
}

// ---- endpoint ----

#[test]
fn a_url_that_is_not_a_scheme_and_a_host_is_not_an_introduction() {
    for url in [
        "ht_tp://example.com/",
        "http://",
        "http:///oobi",
        "http://example.com /oobi",
    ] {
        assert!(Oobi::parse(url).is_err(), "{url}");
    }
    assert!(Oobi::parse("git+ssh://example.com/").is_ok());
}

#[test]
fn the_role_in_an_introductions_path_comes_before_the_one_in_its_query() {
    let id = backer(3).public_key();
    let oobi = Oobi::parse(&format!(
        "http://example.com/oobi/{id}/witness?role=controller"
    ))
    .unwrap();
    assert_eq!(oobi.role.as_deref(), Some("witness"));
    let oobi = Oobi::parse(&format!("http://example.com/oobi/{id}?role=controller")).unwrap();
    assert_eq!(oobi.role.as_deref(), Some("controller"));
}

#[test]
fn only_a_well_known_path_is_well_known() {
    let id = backer(3).public_key();
    let well_known = |path: &str| {
        Oobi::parse(&format!("http://example.com{path}"))
            .unwrap()
            .is_well_known()
    };
    assert!(!well_known(&format!("/oobi/{id}")));
    assert!(!well_known("/.well-known/other"));
    assert!(well_known(&format!("/.well-known/oobi/{id}")));
}

#[test]
fn a_pair_keeps_the_role_of_its_url_and_not_the_endpoint_provider() {
    let (id, other, eid) = (
        backer(3).public_key(),
        backer(4).public_key(),
        backer(5).public_key(),
    );
    let pair = Oobi::pair(
        &format!("http://example.com/oobi/{other}/witness/{eid}"),
        &id,
    )
    .unwrap();
    assert_eq!(pair.id.as_deref(), Some(id.as_str()));
    assert_eq!(pair.role.as_deref(), Some("witness"));
    assert_eq!(pair.eid, None);
}

/// A reply at `route` with the attributes `a`, signed by the key `by`, which cannot rotate.
fn reply(route: &str, a: Value, by: &Signer) -> Message {
    let pre = by.public_key();
    let heading = Heading {
        sender: &pre,
        dt: NOW,
        route,
    };
    receipted(routed::reply(heading, sad(a), Format::V1).unwrap(), by)
}

#[test]
fn a_role_reply_names_an_identifier_and_a_role_of_one_segment() {
    let by = backer(1);
    let (cid, eid) = (by.public_key(), backer(2).public_key());
    let mut endpoints = Endpoints::new();
    let log = Log::new();
    let route = "/end/role/add";
    for (role, eid) in [
        ("witness", "not an identifier"),
        ("", eid.as_str()),
        ("a/b", eid.as_str()),
    ] {
        let message = reply(route, json!({ "cid": cid, "role": role, "eid": eid }), &by);
        assert!(endpoints.process(&message, &log).is_err(), "{role} {eid}");
    }
    let message = reply(
        route,
        json!({ "cid": cid, "role": "witness", "eid": eid }),
        &by,
    );
    assert_eq!(
        endpoints.process(&message, &log).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn a_location_reply_names_a_scheme_of_one_segment() {
    let by = backer(1);
    let eid = by.public_key();
    let mut endpoints = Endpoints::new();
    for scheme in ["", "a/b"] {
        let a = json!({ "eid": eid, "scheme": scheme, "url": "http://example.com/" });
        let message = reply("/loc/scheme", a, &by);
        assert!(
            endpoints.process(&message, &Log::new()).is_err(),
            "{scheme}"
        );
    }
}

#[test]
fn a_watcher_is_asked_to_watch_and_to_stop() {
    let by = backer(1);
    let (cid, watcher, oid) = (
        by.public_key(),
        backer(2).public_key(),
        backer(3).public_key(),
    );
    let oobi = format!("http://example.com/oobi/{oid}");
    let log = Log::new();
    let mut endpoints = Endpoints::new();
    let add = reply(
        &format!("/watcher/{watcher}/add"),
        json!({ "cid": cid, "oid": oid, "oobi": oobi }),
        &by,
    );
    assert_eq!(endpoints.process(&add, &log).unwrap(), Outcome::Accepted);
    assert_eq!(
        endpoints
            .watched(&watcher, std::slice::from_ref(&cid))
            .unwrap(),
        [Watched {
            cid: cid.clone(),
            oid: oid.clone(),
            oobi: Some(oobi)
        }]
    );

    // Another watcher is asked with no introduction: an empty one is none.
    let other = backer(4).public_key();
    let add = reply(
        &format!("/watcher/{other}/add"),
        json!({ "cid": cid, "oid": oid, "oobi": "" }),
        &by,
    );
    assert_eq!(endpoints.process(&add, &log).unwrap(), Outcome::Accepted);
    assert_eq!(
        endpoints
            .watched(&other, std::slice::from_ref(&cid))
            .unwrap()[0]
            .oobi,
        None
    );

    // A route with another action, or no watcher, is refused.
    for route in [
        format!("/watcher/{watcher}/del"),
        "/watcher/someone/add".to_string(),
    ] {
        let message = reply(&route, json!({ "cid": cid, "oid": oid }), &by);
        assert!(endpoints.process(&message, &log).is_err(), "{route}");
    }

    // A later reply asks it to stop.
    let heading = Heading {
        sender: &cid,
        dt: "2026-12-20T10:00:01.000000+00:00",
        route: &format!("/watcher/{watcher}/cut"),
    };
    let cut = receipted(
        routed::reply(heading, sad(json!({ "cid": cid, "oid": oid })), Format::V1).unwrap(),
        &by,
    );
    assert_eq!(endpoints.process(&cut, &log).unwrap(), Outcome::Accepted);
    assert!(endpoints
        .watched(&watcher, std::slice::from_ref(&cid))
        .unwrap()
        .is_empty());
}

#[test]
fn an_admission_at_a_witness_is_an_add_or_a_cut() {
    let by = backer(1);
    let (cid, witness, oid) = (
        by.public_key(),
        backer(2).public_key(),
        backer(3).public_key(),
    );
    let message = reply(
        &format!("/witness/{witness}/del"),
        json!({ "cid": cid, "oid": oid }),
        &by,
    );
    assert!(Endpoints::new().process(&message, &Log::new()).is_err());
}

#[test]
fn an_observer_is_asked_to_follow_a_registry_of_either_kind() {
    let by = backer(1);
    let (cid, oid, issuer) = (
        by.public_key(),
        backer(3).public_key(),
        signer(4).public_key(),
    );
    let url = "http://registrar.example/";
    let log = Log::new();
    let mut endpoints = Endpoints::new();
    let add = reply(
        "/observer/add",
        json!({ "cid": cid, "oid": oid, "url": url, "issuer": issuer, "kind": "keripy" }),
        &by,
    );
    assert_eq!(endpoints.process(&add, &log).unwrap(), Outcome::Accepted);
    assert_eq!(
        endpoints.followed(std::slice::from_ref(&cid)).unwrap(),
        [Followed {
            cid: cid.clone(),
            oid: oid.clone(),
            url: url.into(),
            issuer: issuer.clone(),
            kind: "keripy".into(),
        }]
    );
    let other = reply(
        "/observer/add",
        json!({ "cid": cid, "oid": oid, "url": url, "issuer": issuer, "kind": "other" }),
        &by,
    );
    assert!(Endpoints::new().process(&other, &log).is_err());
}

// Mutants of src/http.rs and src/endpoint.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 87a6cee).
//
// - http.rs 308:50 guard `group.binary` with `true` in `posts`: for a group in the text domain,
//   `Group::to_text` writes the count code again from its code and count, in the width the code
//   gives, and then the body as it was read, so it gives the very characters the stream held.
// - http.rs 421:9 delete arm `("rct", false)` in `answer`: a receipt then falls to `messages`,
//   which refuses any status other than 200, and a status outside 2xx is never 200, so the
//   answer is `Silent` either way.
// - http.rs 632:9 `Party::posted` with `Ok(None)`: every party (`Observer`, `Registrar`,
//   `Witness`, `Watcher`) has a `posted` of its own, so the default is never called.
// - http.rs 658:9 `<impl Party for Observer>::sign` with `Some(vec![])`, `Some(vec![0])` and
//   `Some(vec![1])`: `take` calls `sign` only in the answers to `ksn` and `tsn`, each after
//   `pre`, and an observer has no `pre`, so it is refused before anything is signed.
// - http.rs 680:9 `<impl Party for Observer>::tel` with `None` and with `Some((default,
//   default))`: `take` calls `tel` only in the answer to `tsn`, after `pre`, as above.
// - endpoint.rs 69:13 delete field `id` in `Oobi::blind`: its one caller, `Oobi::pair`, sets
//   `id` itself over what `blind` gives.
// - endpoint.rs 70:13 delete field `role` in `Oobi::blind`: `role: self.role` and `..self`
//   give the same value.
