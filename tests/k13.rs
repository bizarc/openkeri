//! Roadmap row K13, the part in this crate: messages as HTTP requests and
//! responses, what a witness and a watcher answer, where an arriving stream
//! can be cut, and a witness's gossip. No connection is opened here: the
//! sibling crate `openkeri-net` carries these values, and tests them over
//! sockets.

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::http::{self, Introduced, Request, Response, Url};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::notice::{self, Standing};
use openkeri::routed::Heading;
use openkeri::stream;
use openkeri::watch::Watcher;
use openkeri::witness::{self, Promulgation, Witness};

const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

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

/// A key state query for `pre`, to `to`, signed by an asker whose key does not rotate.
fn ask(pre: &str, to: &str) -> Request {
    let asker = witness_key(50);
    let query = http::state_query(pre, to, NOW).unwrap();
    let mut message = Message::new(query.clone(), vec![]);
    message
        .receipts
        .push((asker.public_key(), asker.sign(&query.raw)));
    http::post(&message, Some(to), "/").unwrap()
}

/// A witness with its endpoint records, as a service holds the two.
struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new(n: u8) -> Self {
        Self {
            witness: Witness::new(witness_key(n)).unwrap(),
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

    /// The witness's own signed reply that gives its URL.
    fn location(&self, url: &str) -> Message {
        let pre = self.witness.pre().to_string();
        let heading = Heading {
            sender: &pre,
            dt: NOW,
            route: "",
        };
        let reply = Endpoints::location_reply(heading, &pre, "http", url, Format::V1).unwrap();
        let mut message = Message::new(reply.clone(), vec![]);
        message
            .receipts
            .push((pre, self.witness.sign(&reply.raw).unwrap()));
        message
    }
}

// keripy 1.0.0, tests/app/test_httping.py, test_stream_cesr_request: a query for logs, then an
// inception, as one stream.
const QUERY: &str = concat!(
    r#"{"v":"KERI10JSON000105_","t":"qry","d":"EHtaQHsKzezkQUEYjMjEv6nIf4AhhR9Zy6Av"#,
    r#"cfyGCXkI","dt":"2021-01-01T00:00:00.000000+00:00","r":"logs","rr":"","q":{"s"#,
    r#"":0,"i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","src":"BGKVzj4ve0VSd8"#,
    r#"z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"}}"#
);
const QUERY_ATTACHED: &str = concat!(
    "-VAj-HABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AABAAA9IV9O",
    "7nlInObE0V8E6xphJcv9u_53mP7YFOzESF3RsZOyN_LguuC-ZBBxY_-yjlh-YKeX",
    "jIu5ZwJILbL2bcID"
);
const INCEPTION: &str = concat!(
    r#"{"v":"KERI10JSON00012b_","t":"icp","d":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2"#,
    r#"QV8dDjI3","i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","s":"0","kt":"1"#,
    r#"","k":["DGmIfLmgErg4zFHfPwaDckLNxsLqc5iS_P0QbLjbWR0I"],"nt":"1","n":["EJhRr1"#,
    r#"0e5p7LVB6JwLDIcgqsISktnfe5m60O_I2zZO6N"],"bt":"0","b":[],"c":[],"a":[]}"#
);
const INCEPTION_ATTACHED: &str = concat!(
    "-AABAACihaKoLnoXxRoxGbFfOy67YSh6UxtgjT2oxupnLDz2FlhevGJKTMObbdex",
    "9f0Hqob6uTavSJvsXf5RzitskkkC"
);

#[test]
fn a_stream_becomes_the_requests_keripy_sends() {
    let stream = format!("{QUERY}{QUERY_ATTACHED}{INCEPTION}{INCEPTION_ATTACHED}");
    let requests = http::posts(stream.as_bytes(), None, "/").unwrap();
    assert_eq!(requests.len(), 2);

    let query = &requests[0];
    assert_eq!((query.method.as_str(), query.path.as_str()), ("POST", "/"));
    assert_eq!(query.body, QUERY.as_bytes());
    assert_eq!(query.header("Content-Type"), Some("application/cesr+json"));
    assert_eq!(query.header("Content-Length"), Some("261"));
    assert_eq!(query.header("CESR-ATTACHMENT"), Some(QUERY_ATTACHED));
    assert_eq!(query.header("CESR-DESTINATION"), None);

    let inception = &requests[1];
    assert_eq!(inception.body, INCEPTION.as_bytes());
    assert_eq!(inception.header("Content-Length"), Some("299"));
    assert_eq!(
        inception.header("cesr-attachment"),
        Some(INCEPTION_ATTACHED)
    );

    // Each request reads back as the message it was made from, and one message makes the
    // request the stream made of it. A later keripy names the destination in a header.
    let read = http::posted(inception).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(
        read[0].encode().unwrap(),
        format!("{INCEPTION}{INCEPTION_ATTACHED}")
    );
    let to = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo";
    let again = http::post(&read[0], Some(to), "/receipts").unwrap();
    assert_eq!(again.body, inception.body);
    assert_eq!(again.header("CESR-ATTACHMENT"), Some(INCEPTION_ATTACHED));
    assert_eq!(again.header("CESR-DESTINATION"), Some(to));
    assert_eq!(again.path, "/receipts");
    assert_eq!(http::posted(query).unwrap()[0].event.ilk(), "qry");

    // The whole stream as one request.
    let put = http::put(stream.as_bytes(), "/");
    assert_eq!(put.method, "PUT");
    assert_eq!(http::posted(&put).unwrap().len(), 2);

    // Attachments with no event before them are not a message.
    assert!(http::posts(INCEPTION_ATTACHED.as_bytes(), None, "/").is_err());
}

#[test]
fn a_request_that_is_not_a_message_is_refused_as_keripy_refuses_it() {
    let mut host = Host::new(0);
    let good = http::posts(
        format!("{INCEPTION}{INCEPTION_ATTACHED}").as_bytes(),
        None,
        "/",
    )
    .unwrap()
    .remove(0);

    // keripy 1.0.0, tests/app/test_httping.py, test_parse_cesr_request: no content type, then
    // no attachment header.
    let mut plain = good.clone();
    plain.headers.retain(|(name, _)| name != "Content-Type");
    assert_eq!(host.answer(&plain).status, 406);
    let mut bare = good.clone();
    bare.headers.retain(|(name, _)| name != "CESR-ATTACHMENT");
    assert_eq!(host.answer(&bare).status, 412);
    let mut broken = good.clone();
    broken.body = b"{}".to_vec();
    let refusal = host.answer(&broken);
    assert_eq!(refusal.status, 400);
    assert!(!refusal.reason().is_empty());

    // The message itself is taken: a witness holds the log of any identifier it is sent.
    assert_eq!(host.answer(&good).status, 204);
    assert_eq!(host.answer(&Request::get("/nothing")).status, 404);
    let mut options = good.clone();
    options.method = "OPTIONS".into();
    assert_eq!(host.answer(&options).status, 200);
    let mut delete = good;
    delete.method = "DELETE".into();
    assert_eq!(host.answer(&delete).status, 405);
}

#[test]
fn a_url_is_read_into_the_parts_a_transport_needs() {
    let url = Url::parse("http://witness.example:5642/base/?name=x").unwrap();
    assert_eq!(
        (url.scheme.as_str(), url.host.as_str(), url.port),
        ("http", "witness.example", 5642)
    );
    assert_eq!(url.path, "/base/?name=x");
    assert_eq!(url.at("/receipts"), "/base/receipts");
    assert_eq!(url.at("/"), "/base/");

    let url = Url::parse("https://witness.example").unwrap();
    assert_eq!((url.port, url.path.as_str()), (443, "/"));
    assert_eq!(url.at("/receipts"), "/receipts");
    assert_eq!(Url::parse("http://[::1]:8080/x").unwrap().host, "::1");
    assert_eq!(Url::parse("HTTP://a.example").unwrap().port, 80);
    assert_eq!(Url::parse("tcp://a.example:5631").unwrap().port, 5631);
    assert!(Url::parse("tcp://a.example").is_err());
    assert!(Url::parse("http://a.example:port").is_err());
    assert!(Url::parse("witness.example").is_err());

    let request = Request::get("/query?typ=kel&pre=E%41B&sn=3#x");
    assert_eq!(request.route(), "/query");
    assert_eq!(request.param("pre").as_deref(), Some("EAB"));
    assert_eq!(request.param("sn").as_deref(), Some("3"));
    assert_eq!(request.param("none"), None);
}

/// Every visit of a round-robin, each as a request to the host of the witness it names.
fn promulgate(round: &mut Promulgation, controller: &mut Log, hosts: &mut [Host]) -> usize {
    let mut visits = 0;
    while let Some(visit) = round.next() {
        visits += 1;
        let host = hosts
            .iter_mut()
            .find(|h| h.witness.pre() == visit.witness)
            .unwrap();
        let request = http::visit(&visit).unwrap();
        assert_eq!(request.header("CESR-DESTINATION"), Some(&*visit.witness));
        let response = host.answer(&request);
        round
            .visited(controller, http::answer(&visit, &response))
            .unwrap();
    }
    visits
}

#[test]
fn a_controller_gathers_receipts_from_its_witnesses_over_requests() {
    let mut hosts: Vec<Host> = (0..3).map(Host::new).collect();
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let message = signed(icp.clone(), &signer(1));
    let mut controller = Log::new();
    controller.own(&pre);
    let mut round = Promulgation::start(&mut controller, message.clone(), Source::Local).unwrap();

    // The event goes to `/receipts` and is answered with a receipt; the receipts gathered
    // after a witness's turn go to `/` on the second pass.
    let first = round.next().unwrap();
    assert_eq!(http::visit(&first).unwrap().path, "/receipts");
    assert_eq!(promulgate(&mut round, &mut controller, &mut hosts), 5);
    assert!(round.witnessed());
    for host in &hosts {
        assert_eq!(
            witness::tally(&host.witness.log, &pre, 0)
                .unwrap()
                .unwrap()
                .receipts,
            3
        );
    }
    assert_eq!(
        witness::tally(&controller, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );

    // A witness gives every receipt it holds for an event, by sequence number or by digest.
    let response = hosts[0].answer(&http::receipt_query(&pre, 0));
    assert_eq!(
        response.header("Content-Type"),
        Some("application/json+cesr")
    );
    let receipts = http::messages(&response).unwrap();
    assert_eq!(receipts[0].event.ilk(), "rct");
    assert_eq!(receipts[0].witness_signatures.len(), 3);
    let by_said = Request::get(&format!("/receipts?pre={pre}&said={}", icp.said()));
    assert_eq!(hosts[0].answer(&by_said).body, response.body);
    assert_eq!(hosts[0].answer(&http::receipt_query(&pre, 4)).status, 404);
    assert_eq!(hosts[0].answer(&Request::get("/receipts")).status, 400);
    // A sequence number is decimal digits alone: anything else is refused, not looked for.
    let by_sn = |sn: &str| Request::get(&format!("/receipts?pre={pre}&sn={sn}"));
    for bad in ["x", "", "%2B0", "-0", "0x0", "%200"] {
        assert_eq!(hosts[0].answer(&by_sn(bad)).status, 400, "{bad}");
    }
    assert_eq!(hosts[0].answer(&by_sn("00")).body, response.body);

    // Another version of an event is not signed.
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let fork = interact(
        &pre,
        1,
        icp.said(),
        vec![serde_json::json!({"d": icp.said()})],
    )
    .unwrap();
    let post =
        |event: &Event| http::post(&signed(event.clone(), &signer(1)), None, "/receipts").unwrap();
    assert_eq!(hosts[0].answer(&post(&ixn)).status, 200);
    let refusal = hosts[0].answer(&post(&fork));
    assert_eq!(refusal.status, 409);
    assert!(refusal.reason().contains("seen first"));
    // An event that is out of order waits, and one of an identifier with other witnesses is
    // refused.
    let ahead = interact(&pre, 3, ixn.said(), vec![]).unwrap();
    assert_eq!(hosts[0].answer(&post(&ahead)).status, 202);
    let elsewhere = incept(&terms(5, &[1, 2], 0)).unwrap();
    let request = http::post(&signed(elsewhere, &signer(5)), None, "/receipts").unwrap();
    assert_eq!(hosts[0].answer(&request).status, 400);
    // Only a key event is receipted.
    let query = ask(&pre, hosts[0].witness.pre());
    let mut misplaced = query.clone();
    misplaced.path = "/receipts".into();
    assert_eq!(hosts[0].answer(&misplaced).status, 400);

    // The log, whole and from a sequence number, as a stream.
    let whole = http::messages(&hosts[0].answer(&http::log_query(&pre, None))).unwrap();
    assert_eq!(whole.len(), 2);
    assert_eq!(whole[0].witness_signatures.len(), 3);
    let tail = http::messages(&hosts[0].answer(&http::log_query(&pre, Some(1)))).unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].event.said(), ixn.said());
    assert_eq!(hosts[0].answer(&http::log_query(&pre, Some(9))).status, 404);
    // From a place in the order the host first saw the events.
    let seen = http::messages(&hosts[0].answer(&http::log_query_seen(&pre, 1))).unwrap();
    assert_eq!(seen, tail);
    assert_eq!(hosts[0].answer(&http::log_query_seen(&pre, 9)).status, 404);
    let odd = Request::get(&format!("/query?typ=kel&pre={pre}&fn=x"));
    assert_eq!(hosts[0].answer(&odd).status, 400);
    assert_eq!(hosts[0].answer(&Request::get("/query?pre=x")).status, 400);
    assert_eq!(
        hosts[0]
            .answer(&Request::get(&format!("/query?typ=tel&pre={pre}")))
            .status,
        400
    );

    // The key state as the witness holds it, signed by the witness, in the answer to the query.
    let response = hosts[0].answer(&query);
    let from = hosts[0].witness.pre().to_string();
    let state = http::key_state(&response, &from, &controller).unwrap();
    assert_eq!((state.pre.as_str(), state.sn), (pre.as_str(), 1));
    assert_eq!(
        notice::compare(&state, &hosts[0].witness.log).unwrap(),
        Standing::Same
    );
    assert_eq!(
        notice::compare(&state, &controller).unwrap(),
        Standing::Ahead
    );
    let another = hosts[1].witness.pre().to_string();
    assert!(http::key_state(&response, &another, &controller)
        .unwrap_err()
        .0
        .contains("not signed by"));
    assert_eq!(hosts[0].answer(&ask(&from, &from)).status, 404);

    // The asker may be an identifier whose keys rotate: it signs as an endorser does, naming
    // itself and no event. A query that is not signed is refused, as keripy drops one, and so
    // is one whose signature fails.
    let event = http::state_query(&pre, &from, NOW).unwrap();
    let mut by_controller = Message::new(event.clone(), vec![]);
    by_controller.endorse(
        pre.clone(),
        None,
        vec![signer(1).sign_indexed(&event.raw, 0)],
    );
    let request = http::post(&by_controller, Some(&from), "/").unwrap();
    assert!(request
        .header("CESR-ATTACHMENT")
        .unwrap()
        .contains(pre.as_str()));
    assert_eq!(hosts[0].answer(&request).status, 200);
    let unsigned = http::post(&Message::new(event.clone(), vec![]), None, "/").unwrap();
    assert_eq!(hosts[0].answer(&unsigned).status, 400);
    let mut forged = Message::new(event.clone(), vec![]);
    forged.endorse(
        pre.clone(),
        None,
        vec![signer(7).sign_indexed(&event.raw, 0)],
    );
    let refusal = hosts[0].answer(&http::post(&forged, None, "/").unwrap());
    assert_eq!(refusal.status, 400);
}

#[test]
fn an_event_that_is_not_json_is_posted_under_a_content_type_of_its_own() {
    use openkeri::event::incept_as;
    use openkeri::said::Kind;

    let mut host = Host::new(0);
    for (format, content_type) in [
        (
            Format {
                version: 1,
                kind: Kind::Cbor,
            },
            "application/cesr+cbor",
        ),
        (
            Format {
                version: 1,
                kind: Kind::Mgpk,
            },
            "application/cesr+msgpack",
        ),
        (Format::v2(Kind::Json), "application/cesr+json"),
        (Format::v2(Kind::Cesr), "application/cesr"),
    ] {
        let icp = incept_as(&terms(1, &[0], 1), format).unwrap();
        let message = signed(icp.clone(), &signer(1));
        let request = http::post(&message, None, "/receipts").unwrap();
        assert_eq!(request.header("Content-Type"), Some(content_type));
        assert_eq!(request.body, icp.raw, "{content_type}");
        // The attachments are text whatever the event is, since a header holds text.
        assert!(request
            .header("CESR-ATTACHMENT")
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        let read = http::posted(&request).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0], message, "{content_type}");

        // A witness receipts it as it does a JSON event, and the receipt is in the event's
        // own format.
        let response = host.answer(&request);
        assert_eq!(
            response.status,
            200,
            "{content_type}: {}",
            response.reason()
        );
        let receipt = http::messages(&response).unwrap().remove(0);
        assert_eq!(receipt.event.said(), icp.said());
        assert_eq!(receipt.event.format(), format);
        assert_eq!(receipt.witness_signatures.len(), 1);
    }

    // Attachments that arrive in the binary domain are written as text for the header.
    let icp = incept(&terms(3, &[0], 1)).unwrap();
    let message = signed(icp.clone(), &signer(3));
    let mut stream = icp.raw.clone();
    stream.extend(openkeri::cesr::to_binary(&message.attachments().unwrap()).unwrap());
    let request = http::posts(&stream, None, "/").unwrap().remove(0);
    assert_eq!(
        request.header("CESR-ATTACHMENT"),
        Some(message.attachments().unwrap().as_str())
    );
}

#[test]
fn an_introduction_is_answered_with_logs_and_proofs_and_taken_in_verified() {
    let mut hosts: Vec<Host> = (0..2).map(Host::new).collect();
    let icp = incept(&terms(1, &[0, 1], 2)).unwrap();
    let pre = icp.pre().to_string();
    let mut controller = Log::new();
    controller.own(&pre);
    let mut round =
        Promulgation::start(&mut controller, signed(icp, &signer(1)), Source::Local).unwrap();
    promulgate(&mut round, &mut controller, &mut hosts);

    // Each witness signs for its own URL and posts that to the other, as any message is posted.
    let urls = ["http://127.0.0.1:5642/", "http://127.0.0.1:5643/"];
    let locations: Vec<Message> = (0..2).map(|n| hosts[n].location(urls[n])).collect();
    for host in hosts.iter_mut() {
        for location in &locations {
            let request = http::post(location, None, "/").unwrap();
            assert_eq!(host.answer(&request).status, 204);
        }
    }

    // Someone who knows only a URL and the identifier asks the first witness.
    let oobi = Oobi::parse(&format!("http://127.0.0.1:5642/oobi/{pre}/witness")).unwrap();
    let url = Url::parse(&oobi.url).unwrap();
    let response = hosts[0].answer(&Request::get(&url.path));
    assert_eq!(response.status, 200);
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let Introduced::Endpoints(found) =
        http::introduced(&oobi, &response, &mut log, &mut endpoints).unwrap()
    else {
        panic!("the answer is a stream")
    };
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|e| urls.contains(&e.url.as_str())));
    // The log came with it and was verified, receipts and all.
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().unwrap().receipts, 2);

    // The same for one witness by name, by the well-known paths, and blind.
    let one = format!("/oobi/{pre}/witness/{}", hosts[1].witness.pre());
    let oobi = Oobi::parse(&format!("http://127.0.0.1:5642{one}")).unwrap();
    let response = hosts[0].answer(&Request::get(&one));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let Introduced::Endpoints(found) =
        http::introduced(&oobi, &response, &mut log, &mut endpoints).unwrap()
    else {
        panic!("the answer is a stream")
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].url, urls[1]);
    for path in [
        format!("/.well-known/oobi/{pre}"),
        format!("/.well-known/keri/oobi/{pre}"),
        format!("/oobi/{pre}"),
    ] {
        assert_eq!(hosts[0].answer(&Request::get(&path)).status, 200, "{path}");
    }
    let blind = Oobi::parse("http://127.0.0.1:5642/oobi").unwrap();
    let response = hosts[0].answer(&Request::get("/oobi"));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let Introduced::Endpoints(found) =
        http::introduced(&blind, &response, &mut log, &mut endpoints).unwrap()
    else {
        panic!("the answer is a stream")
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].eid, hosts[0].witness.pre());

    // Nothing is held for an identifier the witness has not seen, and a refusal is not taken in.
    let unknown = format!("/oobi/{}/witness", signer(9).public_key());
    let response = hosts[0].answer(&Request::get(&unknown));
    assert_eq!(response.status, 404);
    assert!(http::introduced(&blind, &response, &mut log, &mut endpoints).is_err());
    assert_eq!(hosts[0].answer(&Request::get("/oobi/a/b/c/d")).status, 404);

    // A reply that does not verify is refused, and what it claims is not believed.
    let mut forged = hosts[1].location("http://attacker.example/");
    forged.receipts[0].1 = hosts[0].witness.sign(&forged.event.raw).unwrap();
    let stream = Response::stream(forged.encode_bytes().unwrap());
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    assert!(http::introduced(&blind, &stream, &mut log, &mut endpoints).is_err());
    assert!(endpoints
        .locations(hosts[1].witness.pre())
        .unwrap()
        .is_empty());

    // Data named by its digest is believed once the digest is computed again.
    let schema = serde_json::json!({
        "$id": "",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object"
    });
    let schema = openkeri::schema::saidify(schema.as_object().unwrap()).unwrap();
    let said = schema["$id"].as_str().unwrap().to_string();
    let data = Oobi::parse(&format!("http://127.0.0.1:5642/oobi/{said}")).unwrap();
    let mut answer = Response::status(200);
    answer
        .headers
        .push(("Content-Type".into(), "application/schema+json".into()));
    answer.body = serde_json::to_vec(&schema).unwrap();
    assert_eq!(
        http::introduced(&data, &answer, &mut log, &mut endpoints).unwrap(),
        Introduced::Data(schema.clone())
    );
    let mut changed = schema;
    changed.insert("type".into(), "array".into());
    answer.body = serde_json::to_vec(&changed).unwrap();
    assert!(http::introduced(&data, &answer, &mut log, &mut endpoints).is_err());
}

#[test]
fn a_watcher_takes_what_it_is_sent_and_answers_from_what_it_holds() {
    let mut watcher = Watcher::with_key(witness_key(7)).unwrap();
    let mut endpoints = Endpoints::new();
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let message = signed(icp, &signer(1));

    let request = http::post(&message, None, "/").unwrap();
    assert_eq!(
        http::watcher(
            &mut watcher,
            &mut endpoints,
            &mut Mailbox::new(),
            &request,
            NOW
        )
        .status,
        204
    );
    assert!(watcher.log.kel(&pre).is_some());
    // A watcher signs no receipt for a posted event: `/receipts` is a witness's.
    let mut misplaced = request.clone();
    misplaced.path = "/receipts".into();
    assert_eq!(
        http::watcher(
            &mut watcher,
            &mut endpoints,
            &mut Mailbox::new(),
            &misplaced,
            NOW
        )
        .status,
        405
    );

    let own = watcher.pre().unwrap();
    let query = ask(&pre, &own);
    let response = http::watcher(
        &mut watcher,
        &mut endpoints,
        &mut Mailbox::new(),
        &query,
        NOW,
    );
    let state = http::key_state(&response, &own, &Log::new()).unwrap();
    assert_eq!((state.pre.as_str(), state.sn), (pre.as_str(), 0));
    let log = http::watcher(
        &mut watcher,
        &mut endpoints,
        &mut Mailbox::new(),
        &http::log_query(&pre, None),
        NOW,
    );
    assert_eq!(http::messages(&log).unwrap().len(), 1);

    // A watcher with no key has nothing to sign a notice with.
    let mut keyless = Watcher::new();
    http::watcher(
        &mut keyless,
        &mut endpoints,
        &mut Mailbox::new(),
        &request,
        NOW,
    );
    let refusal = http::watcher(
        &mut keyless,
        &mut endpoints,
        &mut Mailbox::new(),
        &query,
        NOW,
    );
    assert_eq!(refusal.status, 400);

    // On a direct connection the answers come back as a stream, and a query in the stream
    // is answered in its turn.
    let mut stream = message.encode_bytes().unwrap();
    stream.extend(http::posted(&query).unwrap()[0].encode_bytes().unwrap());
    let back = http::watcher_stream(
        &mut watcher,
        &mut endpoints,
        &mut Mailbox::new(),
        &stream,
        NOW,
    );
    let back = Message::parse_bytes(&back).unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].event.ilk(), "rpy");
}

#[test]
fn a_direct_connection_gets_the_witnesss_receipts_back() {
    let mut host = Host::new(0);
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut stream = signed(icp.clone(), &signer(1)).encode_bytes().unwrap();
    stream.extend(signed(ixn.clone(), &signer(1)).encode_bytes().unwrap());

    let back = http::witness_stream(
        &mut host.witness,
        &mut host.endpoints,
        &mut host.mailbox,
        &stream,
        NOW,
    );
    let receipts = Message::parse_bytes(&back).unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].event.said(), icp.said());
    assert_eq!(receipts[1].event.said(), ixn.said());
    assert!(receipts.iter().all(|r| r.event.ilk() == "rct"));

    // A stream that is still arriving is cut before its last message, whose attachments may
    // not all be in yet, and after its last whole frame.
    let first = signed(icp, &signer(1)).encode_bytes().unwrap();
    assert_eq!(stream::cut(&stream), (first.len(), stream.len()));
    assert_eq!(stream::cut(&first), (0, first.len()));
    let partial = &stream[..stream.len() - 10];
    let (last, end) = stream::cut(partial);
    assert_eq!(last, first.len());
    assert!(end < partial.len() && end > last);
    assert_eq!(stream::cut(&stream[..10]), (0, 0));
    assert_eq!(stream::cut(b""), (0, 0));
}

/// KERIA 0.4.4 puts a forwarded message in one stream twice, first with no signatures and then
/// signed. keripy takes the rest of a stream past a message it refuses, and so does a request
/// here: the request is refused only when every message in it is, with the first one's reason.
#[test]
fn a_refused_message_does_not_stop_the_rest_of_a_stream() {
    let mut host = Host::new(0);
    let to = host.witness.pre().to_string();
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    // A routed message that names its sender and carries no signature is always refused.
    let unsigned = |pre: &str| Message::new(http::state_query(pre, &to, NOW).unwrap(), vec![]);
    let alone = host.answer(&http::post(&unsigned(icp.pre()), Some(&to), "/").unwrap());
    assert_eq!(alone.status, 400, "{}", alone.reason());

    let mut stream = signed(icp.clone(), &signer(1)).encode_bytes().unwrap();
    stream.extend(unsigned(icp.pre()).encode_bytes().unwrap());
    stream.extend(signed(ixn.clone(), &signer(1)).encode_bytes().unwrap());
    let put = host.answer(&http::put(&stream, "/"));
    assert!(put.status < 300, "{} {}", put.status, put.reason());
    let held = host.answer(&Request::get(&format!("/query?typ=kel&pre={}", icp.pre())));
    let events = Message::parse_bytes(&held.body).unwrap();
    let saids: Vec<_> = events.iter().map(|m| m.event.said()).collect();
    assert_eq!(saids, [icp.said(), ixn.said()]);
    let mut from = |sn: &str| {
        let query = format!("/query?typ=kel&pre={}&sn={sn}", icp.pre());
        host.answer(&Request::get(&query))
    };
    for bad in ["x", "", "%2B1", "-1", "0x1", "%201"] {
        assert_eq!(from(bad).status, 400, "{bad}");
    }
    let later = Message::parse_bytes(&from("1").body).unwrap();
    assert_eq!(later[0].event.said(), ixn.said());

    // Every message refused: the request is, with the first message's reason.
    let mut refused = unsigned(icp.pre()).encode_bytes().unwrap();
    refused.extend(unsigned(ixn.pre()).encode_bytes().unwrap());
    let both = host.answer(&http::put(&refused, "/"));
    assert_eq!(both.status, 400);
    assert_eq!(both.reason(), alone.reason());
}

/// Every gossip visit of every witness, as requests between the hosts, until none is due.
/// Gives the count of visits made.
fn gossip(hosts: &mut [Host], fanout: usize) -> usize {
    let mut made = 0;
    loop {
        let mut visits = Vec::new();
        for host in hosts.iter_mut() {
            visits.extend(host.witness.gossip(fanout).unwrap());
        }
        if visits.is_empty() {
            return made;
        }
        for visit in visits {
            made += 1;
            let to = hosts
                .iter_mut()
                .find(|h| h.witness.pre() == visit.witness)
                .unwrap();
            let request = http::visit(&visit).unwrap();
            assert_eq!(request.path, "/");
            let response = to.answer(&request);
            assert_eq!(http::answer(&visit, &response), witness::Answer::Taken);
        }
    }
}

#[test]
fn witnesses_gossip_their_receipts_to_each_other() {
    for fanout in [1, 2, 4] {
        let mut hosts: Vec<Host> = (0..5).map(Host::new).collect();
        let icp = incept(&terms(1, &[0, 1, 2, 3, 4], 3)).unwrap();
        let pre = icp.pre().to_string();
        let message = signed(icp, &signer(1));

        // The controller visits each witness once and passes nothing on.
        for host in hosts.iter_mut() {
            let request = http::post(&message, None, "/receipts").unwrap();
            assert_eq!(host.answer(&request).status, 200);
            assert_eq!(
                witness::tally(&host.witness.log, &pre, 0)
                    .unwrap()
                    .unwrap()
                    .receipts,
                1
            );
        }
        // The witnesses do the rest among themselves.
        let made = gossip(&mut hosts, fanout);
        for host in &hosts {
            assert_eq!(
                witness::tally(&host.witness.log, &pre, 0)
                    .unwrap()
                    .unwrap()
                    .receipts,
                5,
                "fanout {fanout}"
            );
        }
        // No receipt is told to the witness that made it, nor twice to one witness by another:
        // at most each witness tells each other witness each of the other three receipts.
        assert!(made <= 5 * 4 * 3, "{made} visits at fanout {fanout}");
        // With nothing new, nothing is due.
        assert!(hosts
            .iter_mut()
            .all(|h| h.witness.gossip(fanout).unwrap().is_empty()));
    }

    // A visit that was not made is due again.
    let mut hosts: Vec<Host> = (0..3).map(Host::new).collect();
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let request = http::post(&signed(icp, &signer(1)), None, "/receipts").unwrap();
    for host in hosts.iter_mut() {
        host.answer(&request);
    }
    let lost = hosts[0].witness.gossip(4).unwrap();
    assert_eq!(lost.len(), 2);
    assert!(hosts[0].witness.gossip(4).unwrap().is_empty());
    for visit in &lost {
        hosts[0].witness.untold(visit);
    }
    let mut again = hosts[0].witness.gossip(4).unwrap();
    again.sort_by(|a, b| a.witness.cmp(&b.witness));
    let mut lost = lost;
    lost.sort_by(|a, b| a.witness.cmp(&b.witness));
    assert_eq!(again, lost);
    for visit in &again {
        let to = hosts
            .iter_mut()
            .find(|h| h.witness.pre() == visit.witness)
            .unwrap();
        assert_eq!(to.answer(&http::visit(visit).unwrap()).status, 204);
    }
    gossip(&mut hosts, 4);
    assert_eq!(
        witness::tally(&hosts[1].witness.log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );
}
