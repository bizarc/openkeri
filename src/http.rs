//! Messages as HTTP requests and responses, as data, and what a witness or a
//! watcher answers to each.
//!
//! The specifications define one thing about HTTP: an introduction is fetched
//! with a `GET` of its URL. Everything else here is keripy's practice, since
//! that is what a deployed witness speaks:
//!
//! | request | what it carries | answer |
//! |---|---|---|
//! | `POST /` | one message: the event is the body, its attachments the `CESR-ATTACHMENT` header | `204` |
//! | `PUT /` | a whole stream as the body; a message refused does not stop the rest | `204`, or the first refusal when every message is refused |
//! | `POST /receipts` | a key event, as `POST /` carries one | `200` with the witness's receipt, `202` where the event waits |
//! | `GET /receipts?pre=&sn=` | | `200` with every receipt held for the event |
//! | `GET /query?typ=kel&pre=&sn=` | | `200` with the log from that sequence number |
//! | `GET /query?typ=kel&pre=&fn=` | | `200` with the log from that place in the order this host first saw it; openkeri's own |
//! | `GET /oobi/{cid}/{role}/{eid}` and the shorter forms | | `200` with the logs and the signed replies that prove the endpoints |
//! | `POST /` with a `qry` at the route `mbx` | a signed mailbox query | `200` with the messages held, as server-sent events |
//! | `POST /` with an `exn` at the route `/fwd` | a message wrapped for a recipient's mailbox | `204` |
//!
//! A witness signs a key event posted to `/` where the event names it, as
//! one posted to `/receipts`, and leaves the receipt in the controller's
//! mailbox ([`crate::mailbox`]), which is where keripy's controller looks
//! for it.
//!
//! A stream in a response has the content type `application/json+cesr`. A
//! posted event has `application/cesr+json`.
//!
//! Three things here are this crate's own choice, where keripy has no
//! practice:
//!
//! - An event that is not JSON is posted as `application/cesr+cbor`,
//!   `application/cesr+msgpack` or, for a native message, `application/cesr`.
//! - A query message (`qry`) at the route `logs` or `ksn` is answered in the
//!   response to the request that brought it. keripy answers `204` and puts
//!   the answer in the asker's mailbox; here it goes to both places, for an
//!   asker whose log is held. A query is signed, as keripy asks; one signed
//!   by an identifier whose log is not held is answered all the same, since
//!   what it asks for is public.
//! - A witness that holds another version of a posted event answers `409`.
//!
//! This module opens no connection. A [`Request`] and a [`Response`] are
//! values, and a transport carries them: the sibling crate `openkeri-net`
//! does. The service functions ([`witness`], [`watcher`]) take a request and
//! give the response, so a server is a loop around them.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::endpoint::{self, Endpoint, Endpoints, Oobi};
use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::{Log, Source};
use crate::keys::Fault;
use crate::mailbox::{self, Mailbox};
use crate::notice::Notice;
use crate::observer::{self, Observer};
use crate::registrar::{Registered, Registrar};
use crate::routed::{self, Checked, Heading};
use crate::said::{self, Kind, Sad};
use crate::stream::{Frame, Reader};
use crate::tel;
use crate::tsn::{self, CredentialState, RegistryState};
use crate::watch::{Evidence, Watcher};
use crate::witness::{Answer, Visit, Witness, Witnessed};

/// The content type of a posted event in JSON.
pub const CESR_JSON: &str = "application/cesr+json";
/// The content type of a stream of messages in a response.
pub const CESR_STREAM: &str = "application/json+cesr";
/// The header that carries a posted event's attachments, in the text domain.
pub const ATTACHMENT: &str = "CESR-ATTACHMENT";
/// The header that names the identifier a posted message is for.
pub const DESTINATION: &str = "CESR-DESTINATION";

/// An HTTP request, less the host it goes to. `Debug` shows the size of the body, which may
/// carry a controller's secret for witness codes, and not the value of an `Authorization` header.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The path, with the query where there is one.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(
                |(name, value)| match name.eq_ignore_ascii_case("authorization") {
                    true => (name.as_str(), ".."),
                    false => (name.as_str(), value.as_str()),
                },
            )
            .collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &headers)
            .field("body", &format_args!("{} bytes", self.body.len()))
            .finish()
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::new(), 0);
    while at < bytes.len() {
        // Two hexadecimal digits, and nothing else: `from_str_radix` also takes a sign.
        let hex = bytes
            .get(at + 1..at + 3)
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[at], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                at += 1;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Request {
    /// A `GET` of a path.
    pub fn get(path: &str) -> Self {
        Self {
            method: "GET".into(),
            path: path.into(),
            headers: vec![],
            body: vec![],
        }
    }

    /// A header's value. Names match whatever their case.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// The path, less the query.
    pub fn route(&self) -> &str {
        self.path.split(['?', '#']).next().unwrap_or("")
    }

    /// A value from the query.
    pub fn param(&self, name: &str) -> Option<String> {
        let (_, query) = self.path.split_once('?')?;
        query
            .split('#')
            .next()?
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(n, _)| *n == name)
            .map(|(_, v)| unescape(v))
    }
}

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// A response with a status and nothing else.
    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: vec![],
            body: vec![],
        }
    }

    /// A stream of messages, with status `200`.
    pub fn stream(bytes: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".into(), CESR_STREAM.into())],
            body: bytes,
        }
    }

    /// A refusal: a status, and the reason as a JSON body with the one field `description`.
    pub fn refused(status: u16, why: impl std::fmt::Display) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::json!({ "description": why.to_string() })
                .to_string()
                .into_bytes(),
        }
    }

    /// A header's value. Names match whatever their case.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// The reason a refusal gives, where it gives one.
    pub fn reason(&self) -> String {
        serde_json::from_slice::<Value>(&self.body)
            .ok()
            .and_then(|v| v.get("description")?.as_str().map(String::from))
            .unwrap_or_default()
    }
}

/// A URL, in the parts a transport needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// The path, with the query where there is one. `/` where the URL has none.
    pub path: String,
}

impl Url {
    /// Reads a URL with a scheme and a host. The port is the scheme's own where the URL gives
    /// none, or an empty one: 80 for `http`, 443 for `https`. A `tcp` URL states its port.
    pub fn parse(url: &str) -> Result<Self> {
        Oobi::parse(url)?;
        let (scheme, rest) = url.split_once("://").expect("the URL has a scheme");
        let rest = rest.split('#').next().unwrap_or(rest);
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(at);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = match authority.rfind(':') {
            Some(colon) if !authority[colon..].contains(']') => {
                // RFC 3986, 3.2.3 and 6.2.3: a port is decimal digits, and an empty one is the
                // scheme's own. `parse` also takes a sign.
                let digits = &authority[colon + 1..];
                let port = match digits.parse::<u16>() {
                    _ if digits.is_empty() => None,
                    Ok(port) if digits.bytes().all(|b| b.is_ascii_digit()) => Some(port),
                    _ => return err(format!("'{url}' has a port that is not a number")),
                };
                (&authority[..colon], port)
            }
            _ => (authority, None),
        };
        let scheme = scheme.to_ascii_lowercase();
        let port = match (port, scheme.as_str()) {
            (Some(port), _) => port,
            (None, "http") => 80,
            (None, "https") => 443,
            (None, _) => return err(format!("'{url}' states no port")),
        };
        if host.is_empty() {
            return err(format!("'{url}' names no host"));
        }
        Ok(Self {
            scheme,
            host: host.trim_matches(['[', ']']).into(),
            port,
            path: match path {
                "" => "/".into(),
                p if p.starts_with('?') => format!("/{p}"),
                p => p.into(),
            },
        })
    }

    /// The path of a request to this URL at a route: the URL's own path, less its query, then
    /// the route. So an endpoint may sit under a path of its host.
    pub fn at(&self, route: &str) -> String {
        let base = self.path.split('?').next().unwrap_or("/");
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            route.trim_start_matches('/')
        )
    }
}

// ---- messages as requests ----

fn content_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Json => CESR_JSON,
        Kind::Cbor => "application/cesr+cbor",
        Kind::Mgpk => "application/cesr+msgpack",
        Kind::Cesr => "application/cesr",
    }
}

/// One message as a request: `POST` to `path`, the event as the body and its attachments in
/// the `CESR-ATTACHMENT` header. `destination` names the identifier the message is for, where
/// the endpoint serves more than one.
pub fn post(message: &Message, destination: Option<&str>, path: &str) -> Result<Request> {
    let mut requests = posts(&message.encode_bytes()?, destination, path)?;
    match requests.len() {
        1 => Ok(requests.remove(0)),
        _ => err("the message does not encode as one message"),
    }
}

/// A stream as requests, one for each message in it, as keripy sends a stream. The bytes of
/// each event and of its attachments are sent as they stand in the stream; attachments in the
/// binary domain are written as text, since a header holds text.
pub fn posts(stream: &[u8], destination: Option<&str>, path: &str) -> Result<Vec<Request>> {
    let mut reader = Reader::new(stream);
    let mut parts: Vec<(Kind, Vec<u8>, String)> = Vec::new();
    loop {
        let start = reader.position();
        let Some(frame) = reader.next_frame()? else {
            break;
        };
        let raw = &reader.bytes()[start..reader.position()];
        match frame {
            Frame::Message(body) => parts.push((body.version.kind, body.bytes, String::new())),
            Frame::GenusVersion(_) => {}
            Frame::Group(group) => {
                let native = group.table == crate::cesr::Table::V2
                    && matches!(group.counter.letter(), 'F' | 'G');
                match parts.last_mut() {
                    _ if native => parts.push((Kind::Cesr, raw.to_vec(), String::new())),
                    Some((_, _, attachments)) if group.binary => {
                        *attachments += &group.to_text()?
                    }
                    Some((_, _, attachments)) => *attachments += &String::from_utf8_lossy(raw),
                    None => {
                        return err("the stream starts with attachments and no event before them")
                    }
                }
            }
        }
    }
    Ok(parts
        .into_iter()
        .map(|(kind, body, attachments)| {
            let mut headers = vec![
                ("Content-Type".to_string(), content_type(kind).to_string()),
                ("Content-Length".to_string(), body.len().to_string()),
                (ATTACHMENT.to_string(), attachments),
            ];
            if let Some(destination) = destination {
                headers.push((DESTINATION.to_string(), destination.to_string()));
            }
            Request {
                method: "POST".into(),
                path: path.into(),
                headers,
                body,
            }
        })
        .collect())
}

/// A whole stream as one request: `PUT` to `path`, the stream as the body.
pub fn put(stream: &[u8], path: &str) -> Request {
    Request {
        method: "PUT".into(),
        path: path.into(),
        headers: vec![
            ("Content-Type".into(), CESR_STREAM.into()),
            ("Content-Length".into(), stream.len().to_string()),
        ],
        body: stream.to_vec(),
    }
}

/// The messages a request carries: the one of a `POST`, joined again from its body and its
/// attachment header, or every one in the stream of a `PUT`. The error is the response keripy
/// gives: `406` for another content type, `412` for a missing attachment header, `400` for a
/// body that is not a message.
fn carried(request: &Request) -> std::result::Result<Vec<Message>, Response> {
    let bad = |e: crate::error::Error| Response::refused(400, e);
    if request.method == "PUT" {
        return Message::parse_bytes(&request.body).map_err(bad);
    }
    let kind = request.header("Content-Type").unwrap_or("");
    if !kind.starts_with("application/cesr") {
        return Err(Response::refused(406, "Unacceptable content type."));
    }
    let Some(attachments) = request.header(ATTACHMENT) else {
        return Err(Response::refused(
            412,
            "Missing required attachment header.",
        ));
    };
    let mut bytes = request.body.clone();
    bytes.extend_from_slice(attachments.as_bytes());
    let messages = Message::parse_bytes(&bytes).map_err(bad)?;
    match messages.len() {
        1 => Ok(messages),
        n => Err(Response::refused(
            400,
            format!("a posted request carries one message, and this one carries {n}"),
        )),
    }
}

/// The messages a request carries, as [`post`], [`posts`] and [`put`] wrote them.
pub fn posted(request: &Request) -> Result<Vec<Message>> {
    carried(request).map_err(|refusal| crate::error::Error(refusal.reason()))
}

/// The messages in a response that is a stream. A status other than `200` is an error, with
/// the reason the response gives.
pub fn messages(response: &Response) -> Result<Vec<Message>> {
    if response.status != 200 {
        return err(format!(
            "the answer is status {}: {}",
            response.status,
            response.reason()
        ));
    }
    Message::parse_bytes(&response.body)
}

// ---- the asking side ----

/// A visit of a round-robin or of a witness's gossip, as a request. The event itself goes to
/// `/receipts`, which answers with the witness's receipt. Receipts go to `/`.
pub fn visit(visit: &Visit) -> Result<Request> {
    let route = match visit.message.event.ilk() {
        "rct" => "/",
        _ => "/receipts",
    };
    post(&visit.message, Some(&visit.witness), route)
}

/// What a witness answered to a visit. An event is answered by a receipt in a `200`; any other
/// answer to it, a `202` among them, leaves the witness silent for this pass. Receipts are
/// answered by any `2xx`.
pub fn answer(visit: &Visit, response: &Response) -> Answer {
    let ok = (200..300).contains(&response.status);
    match (visit.message.event.ilk(), ok) {
        ("rct", true) => Answer::Taken,
        ("rct", false) => Answer::Silent,
        _ => match messages(response) {
            Ok(mut receipts) if receipts.len() == 1 && receipts[0].event.ilk() == "rct" => {
                Answer::Receipt(Box::new(receipts.remove(0)))
            }
            _ => Answer::Silent,
        },
    }
}

/// Asks for a log from a sequence number on, or whole: `GET /query?typ=kel`.
pub fn log_query(pre: &str, sn: Option<u128>) -> Request {
    Request::get(&match sn {
        Some(sn) => format!("/query?typ=kel&pre={pre}&sn={sn}"),
        None => format!("/query?typ=kel&pre={pre}"),
    })
}

/// Asks for a log from a place in the order the host first saw its events on: `GET /query?typ=kel`
/// with `fn`, the place in decimal, from 0. It gives what the host took in from there on, a
/// recovery among it, however low its sequence number; a query by sequence number leaves out a
/// recovery whose own number is lower. The order is the host's own, and another host's differs. A
/// host that does not know `fn`, as keripy's, gives the whole log.
pub fn log_query_seen(pre: &str, seen: u128) -> Request {
    Request::get(&format!("/query?typ=kel&pre={pre}&fn={seen}"))
}

/// Asks for a part of a registry of keripy's kind, so that neither side holds a large one whole:
/// `GET /query?typ=tel` with `limit`, the most credentials whose events are given, and `after`,
/// the credential to go on from, in the order of their identifiers. The part that begins the
/// registry, asked for with no `after`, has its management events first. One that gives fewer
/// credentials than `limit` is the last. A host that does not know `limit`, as keripy's, gives
/// the whole registry each time.
pub fn registry_page(registry: &str, after: Option<&str>, limit: usize) -> Request {
    let after = after.map_or(String::new(), |id| format!("&after={id}"));
    Request::get(&format!(
        "/query?typ=tel&reg={registry}&limit={limit}{after}"
    ))
}

/// Asks a witness for every receipt it holds for an event: `GET /receipts`.
pub fn receipt_query(pre: &str, sn: u128) -> Request {
    Request::get(&format!("/receipts?pre={pre}&sn={sn}"))
}

/// A query for the key state of `pre` as `to` holds it: a query message at the route `ksn`. The
/// asker signs it and posts it to `/` ([`post`]): keripy drops a query that is not signed. One
/// whose key does not rotate signs with [`Message::receipts`], one whose keys rotate with
/// [`Message::endorse`] and no event named.
pub fn state_query(pre: &str, to: &str, dt: &str) -> Result<Event> {
    let Value::Object(q) = serde_json::json!({ "i": pre, "src": to }) else {
        unreachable!()
    };
    let heading = Heading {
        sender: "",
        dt,
        route: "ksn",
    };
    routed::query(heading, "", q, Format::V1)
}

/// The key state notice in the answer to [`state_query`], once its signature by `from`
/// verifies. `from` signs with a key that cannot rotate, or `log` holds its log.
pub fn key_state(response: &Response, from: &str, log: &Log) -> Result<Notice> {
    let replies = messages(response)?;
    let [reply] = &replies[..] else {
        return err("the answer to a key state query is one reply");
    };
    match routed::authenticate(reply, log)? {
        Checked::By(authors) if authors.iter().any(|a| a.pre == from) => {
            Notice::in_reply(&reply.event)
        }
        Checked::By(_) => err(format!("the key state notice is not signed by {from}")),
        Checked::Waits(reason) => err(format!("the key state notice cannot be checked: {reason}")),
    }
}

/// A query for the state of `registry`, a registry of keripy's kind, and of `credential` in it
/// where one is named: a query message at the route `tsn`, asked of a party that holds the
/// registry and signs, such as a witness of the issuer. It is signed and posted as
/// [`state_query`] is.
pub fn transaction_state_query(
    registry: &str,
    credential: Option<&str>,
    dt: &str,
) -> Result<Event> {
    let Value::Object(q) = serde_json::json!({ "i": credential.unwrap_or(""), "ri": registry })
    else {
        unreachable!()
    };
    let heading = Heading {
        sender: "",
        dt,
        route: "tsn",
    };
    routed::query(heading, "", q, Format::V1)
}

/// The transaction state notices in the answer to [`transaction_state_query`], once each
/// reply's signature by `from` verifies and its route names `from`: the registry's state, then
/// the credential's where it is issued. Check what they claim against the registries held with
/// [`tsn::compare`].
pub fn transaction_states(response: &Response, from: &str, log: &Log) -> Result<Vec<tsn::State>> {
    let replies = messages(response)?;
    if replies.is_empty() || replies.len() > 2 {
        return err("the answer to a transaction state query is one reply or two");
    }
    let mut states = Vec::new();
    for reply in &replies {
        match routed::authenticate(reply, log)? {
            Checked::By(authors) if authors.iter().any(|a| a.pre == from) => {}
            Checked::By(_) => {
                return err(format!(
                    "the transaction state notice is not signed by {from}"
                ))
            }
            Checked::Waits(reason) => {
                return err(format!(
                    "the transaction state notice cannot be checked: {reason}"
                ))
            }
        }
        if tsn::State::signer_in(&reply.event) != Some(from) {
            return err(format!(
                "the route of the transaction state notice does not name {from}"
            ));
        }
        states.push(tsn::State::in_reply(&reply.event)?);
    }
    Ok(states)
}

/// What an introduction gave, once what came back was verified.
#[derive(Debug, Clone, PartialEq)]
pub enum Introduced {
    /// The endpoints that signed replies now authorize for what the introduction names. For a
    /// blind introduction, the endpoints of whoever signed for a URL in the answer.
    Endpoints(Vec<Endpoint>),
    /// The answer was itself introductions, to follow in turn.
    More(Vec<Oobi>),
    /// The data the introduction names by its digest, which was computed again.
    Data(Sad),
}

/// Takes in the answer to the `GET` of an introduction's URL. A stream is processed: key events
/// and receipts by `log`, as from any remote source, and signed replies by `endpoints`, so
/// nothing is believed that does not verify. Any other body is data named by its digest, or an
/// unsigned reply that introduces further.
pub fn introduced(
    oobi: &Oobi,
    response: &Response,
    log: &mut Log,
    endpoints: &mut Endpoints,
) -> Result<Introduced> {
    if response.status != 200 {
        return err(format!(
            "the introduction was answered with status {}: {}",
            response.status,
            response.reason()
        ));
    }
    let kind = response.header("Content-Type").unwrap_or("");
    if !kind.starts_with(CESR_STREAM) {
        let Ok(Value::Object(data)) = serde_json::from_slice::<Value>(&response.body) else {
            return err("the introduction was answered with a body that is not a field map");
        };
        if data.get("t").and_then(Value::as_str) == Some("rpy") {
            let reply = Event::from_sad(data)?;
            return Ok(Introduced::More(Oobi::from_reply(&reply)?));
        }
        endpoint::fetched(oobi.id.as_deref().unwrap_or(&oobi.url), &data)?;
        return Ok(Introduced::Data(data));
    }
    let (mut replies, mut more, mut signers) = (Vec::new(), Vec::new(), Vec::new());
    for message in Message::parse_bytes(&response.body)? {
        let route = message.event.ked.get("r").and_then(Value::as_str);
        match (message.event.ilk(), route) {
            ("rpy", Some(route)) if route.starts_with("/oobi") => {
                more.extend(Oobi::from_reply(&message.event)?)
            }
            ("rpy", _) => replies.push(message),
            _ => {
                log.receive(message, Source::Remote)?;
            }
        }
    }
    // A reply may be signed by an identifier whose log came later in the stream, so the
    // replies are taken once the logs are in.
    for reply in &replies {
        match endpoints.process(reply, log)? {
            endpoint::Outcome::Waits(reason) => {
                return err(format!(
                    "a reply in the introduction cannot be checked: {reason}"
                ))
            }
            _ => {
                let eid = reply.event.ked.get("a").and_then(|a| a.get("eid"));
                if let (Some("/loc/scheme"), Some(Value::String(eid))) =
                    (reply.event.ked.get("r").and_then(Value::as_str), eid)
                {
                    signers.push(eid.clone());
                }
            }
        }
    }
    if !more.is_empty() {
        return Ok(Introduced::More(more));
    }
    Ok(Introduced::Endpoints(if oobi.is_blind() {
        signers.sort();
        signers.dedup();
        let mut found = Vec::new();
        for eid in &signers {
            found.extend(endpoints.locations(eid)?);
        }
        found
    } else {
        oobi.proven(endpoints, log)?
    }))
}

// ---- the answering side ----

/// What a party gives back for a message it took, if anything.
type Taken = std::result::Result<Option<Message>, Fault>;

/// A refusal for what the party did not do: `400` where the message does not hold, and `503`
/// where the party's own key did not sign, so that the message is sent again.
fn faulty(fault: Fault) -> Response {
    match fault {
        Fault::Refused(e) => Response::refused(400, e),
        Fault::Unsigned(e) => Response::refused(503, e),
    }
}

/// What the two services have in common: logs, and a key that may sign.
trait Party {
    fn log(&mut self) -> &mut Log;
    fn pre(&self) -> Option<String>;
    fn sign(&self, bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault>;
    /// Takes a key event that came over a connection the operator vouches for, and gives what
    /// goes back on it.
    fn direct(&mut self, message: Message) -> Taken;
    /// Takes a key event that was posted to `/`, and gives the receipt for it where the party
    /// signs one.
    fn posted(&mut self, message: Message) -> Taken {
        self.log().receive(message, Source::Remote)?;
        Ok(None)
    }
    fn receipt(&mut self, receipt: Message) -> Result<()>;
    /// Takes a message of a kind only this party takes, and gives what answers it, if
    /// anything. Nothing where it takes none such.
    fn other(&mut self, _message: &Message) -> Option<Taken> {
        None
    }
    /// The events of a registry of keripy's kind as a stream, where the party holds
    /// registries.
    fn registry(&self, _registry: &str, _credential: Option<&str>) -> Option<Result<Vec<u8>>> {
        None
    }
    /// The registries of keripy's kind it holds, with the logs that anchor them.
    fn tel(&self) -> Option<(&tel::Registries, &Log)> {
        None
    }
}

impl Party for Observer {
    fn log(&mut self) -> &mut Log {
        &mut self.log
    }
    fn pre(&self) -> Option<String> {
        None
    }
    fn sign(&self, _bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault> {
        Ok(None)
    }
    fn direct(&mut self, message: Message) -> Taken {
        self.posted(message)
    }
    /// A key event may anchor registry events that wait for it.
    fn posted(&mut self, message: Message) -> Taken {
        self.log.receive(message, Source::Remote)?;
        self.retry();
        Ok(None)
    }
    fn receipt(&mut self, receipt: Message) -> Result<()> {
        self.log.receive(receipt, Source::Remote).map(|_| ())
    }
    fn other(&mut self, message: &Message) -> Option<Taken> {
        observer::is_registry_event(message.event.ilk()).then(|| {
            self.take(message.clone())?;
            Ok(None)
        })
    }
    fn registry(&self, registry: &str, credential: Option<&str>) -> Option<Result<Vec<u8>>> {
        Some(self.replay(registry, credential))
    }
    fn tel(&self) -> Option<(&tel::Registries, &Log)> {
        Some((&self.tel, &self.log))
    }
}

impl Party for Registrar {
    fn log(&mut self) -> &mut Log {
        &mut self.log
    }
    fn pre(&self) -> Option<String> {
        Some(Registrar::pre(self).to_string())
    }
    fn sign(&self, _bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault> {
        Ok(None)
    }
    /// A registrar gives no receipt: its answer is the entry on its ledger.
    fn direct(&mut self, message: Message) -> Taken {
        self.register(message, Source::Local)?;
        Ok(None)
    }
    fn posted(&mut self, message: Message) -> Taken {
        let named = self.log.state_after(&message);
        let own = Registrar::pre(self).to_string();
        match named.is_ok_and(|s| s.registrar_backers && s.witnesses.contains(&own)) {
            true => self.direct(message),
            false => {
                self.log.receive(message, Source::Remote)?;
                Ok(None)
            }
        }
    }
    fn receipt(&mut self, receipt: Message) -> Result<()> {
        self.log.receive(receipt, Source::Remote).map(|_| ())
    }
}

impl Party for Witness {
    fn log(&mut self) -> &mut Log {
        &mut self.log
    }
    fn pre(&self) -> Option<String> {
        Some(Witness::pre(self).to_string())
    }
    fn sign(&self, bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault> {
        self.signed(bytes).map(Some)
    }
    /// A key event may anchor registry events that wait for it.
    fn direct(&mut self, message: Message) -> Taken {
        let witnessed = self.witnessed(message, Source::Local);
        self.retry_registries();
        Ok(match witnessed? {
            Witnessed::Receipt(receipt) => Some(*receipt),
            _ => None,
        })
    }
    /// An event that names the witness is signed as one posted to `/receipts` is, which is
    /// how keripy's witness takes it; any other is held as a validator holds it.
    fn posted(&mut self, message: Message) -> Taken {
        let named = self.log.state_after(&message);
        if named.is_ok_and(|state| state.witnesses.iter().any(|w| w == Witness::pre(self))) {
            self.direct(message)
        } else {
            let taken = self.log.receive(message, Source::Remote).map(|_| None);
            self.retry_registries();
            Ok(taken?)
        }
    }
    fn receipt(&mut self, receipt: Message) -> Result<()> {
        let taken = Witness::receipt(self, receipt).map(|_| ());
        self.retry_registries();
        taken
    }
    /// An issuer sends its registry events to its witnesses, as keripy does. A witness that
    /// is one of the registry's backers answers with the event and its signature.
    fn other(&mut self, message: &Message) -> Option<Taken> {
        observer::is_registry_event(message.event.ilk()).then(|| {
            let (_, signed) = self.backed(message.clone())?;
            Ok(signed)
        })
    }
    fn registry(&self, registry: &str, credential: Option<&str>) -> Option<Result<Vec<u8>>> {
        Some(self.registry_replay(registry, credential))
    }
    fn tel(&self) -> Option<(&tel::Registries, &Log)> {
        Some((&self.tel, &self.log))
    }
}

impl Party for Watcher {
    fn log(&mut self) -> &mut Log {
        &mut self.log
    }
    fn pre(&self) -> Option<String> {
        Watcher::pre(self)
    }
    fn sign(&self, bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault> {
        self.signed(bytes)
    }
    fn direct(&mut self, message: Message) -> Taken {
        self.see(message)?;
        Ok(None)
    }
    fn posted(&mut self, message: Message) -> Taken {
        self.see(message)?;
        Ok(None)
    }
    fn receipt(&mut self, receipt: Message) -> Result<()> {
        self.see(receipt).map(|_| ())
    }
}

fn is_key_event(ilk: &str) -> bool {
    matches!(ilk, "icp" | "rot" | "ixn" | "dip" | "drt")
}

/// The sequence number a query names: a number, or hex text.
fn number(value: Option<&Value>) -> Option<u128> {
    match value? {
        Value::Number(n) => n.as_u64().map(u128::from),
        Value::String(hex) => u128::from_str_radix(hex, 16).ok(),
        _ => None,
    }
}

/// The log of `pre` from `sn` on, as a stream to send.
fn replayed(log: &Log, pre: &str, sn: u128) -> Result<Option<Vec<u8>>> {
    replayed_from(log, pre, sn, 0)
}

/// The log of `pre` from `sn` on and from the first-seen number `seen` on, in the order first
/// seen, as a stream to send. Only the events from there on are read: an event's first-seen
/// number is never less than its sequence number.
fn replayed_from(log: &Log, pre: &str, sn: u128, seen: u128) -> Result<Option<Vec<u8>>> {
    let Some(kel) = log.read(pre)? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for message in kel.replay_messages(seen.max(sn)) {
        let message = message?;
        if message.event.sn()? >= sn {
            out.extend(message.encode_bytes()?);
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// A refusal where what is held could not be read: the store failed, or was altered.
fn unread(e: crate::error::Error) -> Response {
    Response::refused(500, e)
}

/// Takes one message that came in a `POST /`, a `PUT /` or on a direct connection, and adds
/// what answers it to `out`.
fn take<P: Party>(
    party: &mut P,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    message: Message,
    direct: bool,
    now: &str,
    out: &mut Vec<u8>,
) -> std::result::Result<(), Response> {
    let bad = |e: crate::error::Error| Response::refused(400, e);
    let ilk = message.event.ilk().to_string();
    match ilk.as_str() {
        "rct" => party
            .receipt(message)
            .map_err(|e| Response::refused(409, e))?,
        ilk if is_key_event(ilk) => {
            let pre = message.event.pre().to_string();
            let receipt = match direct {
                true => party.direct(message),
                false => party.posted(message),
            };
            // The receipt goes back on a direct connection, and into the controller's mailbox
            // either way, where a controller that posted the event looks for it.
            if let Some(receipt) = receipt.map_err(faulty)? {
                let bytes = receipt.encode_bytes().map_err(bad)?;
                mailbox
                    .put_at(&pre, "/receipt", &bytes, now)
                    .map_err(unread)?;
                if direct {
                    out.extend(bytes);
                }
            }
            // A query that waited for this log to anchor a seal is answered now.
            mailbox.answer(party.log(), &pre, now).map_err(unread)?;
        }
        "rpy" => {
            endpoints.process(&message, party.log()).map_err(bad)?;
        }
        "exn" if said::text(&message.event.ked, "r").ok() == Some(mailbox::FORWARD) => {
            match mailbox
                .forward_at(&message, party.log(), now)
                .map_err(bad)?
            {
                Checked::By(_) => {}
                Checked::Waits(why) => {
                    return Err(Response::refused(
                        404,
                        format!("the forwarding message cannot be checked yet: {why}"),
                    ))
                }
            }
        }
        "qry" if mailbox::asked(&message.event).is_some() => {
            // On a direct connection the messages go back as they are; over HTTP the query is
            // answered before it reaches here.
            let (pre, mut topics) = reading(party.log(), &message)?;
            out.extend(mailbox.stream(&pre, &mut topics).map_err(unread)?);
        }
        "qry" => {
            // A query is signed, as keripy asks, and a signature that fails is refused. What is
            // asked for is public, so a query signed by an identifier whose log is not held,
            // whose signature cannot be checked yet, is answered all the same.
            let asked_by = routed::authenticate(&message, party.log()).map_err(bad)?;
            // The answer goes back at once, and into the mailbox of an asker who is known,
            // which is where a keripy controller looks for it.
            let mut askers: Vec<String> = Vec::new();
            if let Checked::By(authors) = &asked_by {
                for author in authors {
                    if party.log().read(&author.pre).map_err(unread)?.is_some() {
                        askers.push(author.pre.clone());
                    }
                }
            }
            let event = &message.event;
            let q = event.ked.get("q");
            let field = |label: &str| q.and_then(|q| q.get(label));
            let route = said::text(&event.ked, "r").map_err(bad)?;
            if route.trim_start_matches('/') == "tels" {
                // keripy's query for a registry: `ri` names it, and `i` one credential of it.
                let Some(Value::String(registry)) = field("ri") else {
                    return Err(Response::refused(400, "the query names no registry"));
                };
                let credential = field("i").and_then(Value::as_str).filter(|i| !i.is_empty());
                let Some(replay) = party.registry(registry, credential) else {
                    return Err(Response::refused(400, "no registries are held here"));
                };
                let stream = replay.map_err(bad)?;
                if stream.is_empty() {
                    return Err(Response::refused(
                        404,
                        format!("no registry {registry} is held"),
                    ));
                }
                for asker in &askers {
                    for one in Message::parse_bytes(&stream).map_err(bad)? {
                        let bytes = one.encode_bytes().map_err(bad)?;
                        mailbox
                            .put_at(asker, "/replay", &bytes, now)
                            .map_err(unread)?;
                    }
                }
                out.extend(stream);
                return Ok(());
            }
            if route.trim_start_matches('/') == "tsn" {
                // keripy's query for the state of a registry, `ri`, and of one credential of it,
                // `i`, where `i` is not empty. Each state is a signed reply.
                let Some(Value::String(registry)) = field("ri") else {
                    return Err(Response::refused(400, "the query names no registry"));
                };
                let credential = field("i").and_then(Value::as_str).filter(|i| !i.is_empty());
                let Some(own) = party.pre() else {
                    return Err(Response::refused(
                        400,
                        "this party has no key to sign a transaction state notice with",
                    ));
                };
                let Some((registries, log)) = party.tel() else {
                    return Err(Response::refused(400, "no registries are held here"));
                };
                let Some(held) = registries.registry(registry).map_err(unread)? else {
                    return Err(Response::refused(
                        404,
                        format!("no registry {registry} is held"),
                    ));
                };
                let heading = Heading {
                    sender: &own,
                    dt: now,
                    route: "",
                };
                let mut replies = vec![RegistryState::of(&held, now)
                    .and_then(|state| state.reply(heading, event.format()))
                    .map_err(bad)?];
                // A credential the registry does not hold as issued has no state to give: the
                // registry's state goes back alone.
                let state = match credential {
                    Some(credential) => {
                        CredentialState::of(&held, credential, log).map_err(unread)?
                    }
                    None => None,
                };
                if let Some(state) = state {
                    replies.push(state.reply(heading, event.format()).map_err(bad)?);
                }
                let mut stream = Vec::new();
                for reply in replies {
                    let Some(signature) = party.sign(&reply.raw).map_err(faulty)? else {
                        return Err(Response::refused(
                            400,
                            "this party has no key to sign a transaction state notice with",
                        ));
                    };
                    let mut reply = Message::new(reply, vec![]);
                    reply.receipts.push((own.clone(), signature));
                    let bytes = reply.encode_bytes().map_err(bad)?;
                    for asker in &askers {
                        mailbox
                            .put_at(asker, "/reply", &bytes, now)
                            .map_err(unread)?;
                    }
                    stream.extend(bytes);
                }
                out.extend(stream);
                return Ok(());
            }
            let Some(Value::String(pre)) = field("i") else {
                return Err(Response::refused(400, "the query names no identifier"));
            };
            match route.trim_start_matches('/') {
                "logs" => {
                    // A query that names a seal is for the log once it anchors the seal. Until
                    // then it is held, and the answer goes to the asker's mailbox.
                    if let Some(seal) = field("a").filter(|a| a.is_object()) {
                        let anchored = match party.log().read(pre).map_err(unread)? {
                            Some(kel) => kel.first_anchoring(seal).map_err(unread)?.is_some(),
                            None => false,
                        };
                        if !anchored {
                            if askers.is_empty() {
                                return Err(Response::refused(
                                    404,
                                    format!("no event of {pre} anchors the seal yet, and the asker has no mailbox here"),
                                ));
                            }
                            for asker in &askers {
                                mailbox.wait(asker, pre, seal);
                            }
                            return Ok(());
                        }
                    }
                    let sn = number(field("s")).unwrap_or(0);
                    // keripy's `fn`: the first-seen number to replay from.
                    let seen = number(field("fn")).unwrap_or(0);
                    let answer = replayed_from(party.log(), pre, sn, seen).map_err(unread)?;
                    // A delegated log is checked against its delegator's, which goes with it
                    // whole, as keripy sends it, so the asker can take the delegated events.
                    let state = party.log().latest(pre).map_err(unread)?;
                    let delegator = state.and_then(|state| state.delegator);
                    let answer = match (answer, delegator) {
                        (Some(mut stream), Some(delegator)) => {
                            stream.extend(
                                replayed(party.log(), &delegator, 0)
                                    .map_err(unread)?
                                    .unwrap_or_default(),
                            );
                            Some(stream)
                        }
                        (answer, _) => answer,
                    };
                    match answer {
                        Some(stream) => {
                            for asker in &askers {
                                for one in Message::parse_bytes(&stream).map_err(bad)? {
                                    let bytes = one.encode_bytes().map_err(bad)?;
                                    mailbox
                                        .put_at(asker, "/replay", &bytes, now)
                                        .map_err(unread)?;
                                }
                            }
                            out.extend(stream)
                        }
                        None => {
                            return Err(Response::refused(
                                404,
                                format!("no log of {pre} is held from sequence number {sn}"),
                            ))
                        }
                    }
                }
                "ksn" => {
                    let Some(own) = party.pre() else {
                        return Err(Response::refused(
                            400,
                            "this party has no key to sign a key state notice with",
                        ));
                    };
                    let Some(kel) = party.log().read(pre).map_err(unread)? else {
                        return Err(Response::refused(404, format!("no log of {pre} is held")));
                    };
                    let heading = Heading {
                        sender: &own,
                        dt: now,
                        route: "",
                    };
                    let reply = Notice::of(&kel, now)
                        .and_then(|notice| notice.reply(heading, event.format()))
                        .map_err(bad)?;
                    let Some(signature) = party.sign(&reply.raw).map_err(faulty)? else {
                        return Err(Response::refused(
                            400,
                            "this party has no key to sign a key state notice with",
                        ));
                    };
                    let mut reply = Message::new(reply, vec![]);
                    reply.receipts.push((own, signature));
                    let bytes = reply.encode_bytes().map_err(bad)?;
                    for asker in &askers {
                        mailbox
                            .put_at(asker, "/reply", &bytes, now)
                            .map_err(unread)?;
                    }
                    out.extend(bytes);
                }
                other => {
                    return Err(Response::refused(
                        400,
                        format!("'{other}' is not a query route answered here"),
                    ))
                }
            }
        }
        other => match party.other(&message) {
            Some(taken) => {
                if let Some(answer) = taken.map_err(faulty)? {
                    out.extend(answer.encode_bytes().map_err(bad)?);
                }
            }
            None => {
                return Err(Response::refused(
                    400,
                    format!("'{other}' messages are not taken here"),
                ))
            }
        },
    }
    Ok(())
}

/// Checks a mailbox query, and gives whose mailbox it reads and from where.
fn reading(
    log: &Log,
    message: &Message,
) -> std::result::Result<(String, BTreeMap<String, u64>), Response> {
    let checked = routed::authenticate(message, log).map_err(|e| Response::refused(400, e))?;
    let Some((pre, topics)) = mailbox::asked(&message.event) else {
        return Err(Response::refused(400, "the message is not a mailbox query"));
    };
    match checked {
        Checked::Waits(why) => Err(Response::refused(
            404,
            format!("the query cannot be checked yet: {why}"),
        )),
        by if mailbox::may_read(&by, &pre, log).map_err(unread)? => Ok((pre, topics)),
        _ => Err(Response::refused(
            403,
            format!("the query is not signed by {pre} or by a member of it"),
        )),
    }
}

/// Whose mailbox a request reads and from where, where the request is a mailbox query. A host
/// that keeps the connection open after the first answer moves the places past what that
/// answer held ([`mailbox::read`] over [`mailbox::deliveries`]) and sends what
/// [`Mailbox::events`] gives from then on.
pub fn following(request: &Request) -> Option<(String, BTreeMap<String, u64>)> {
    let mut messages = posted(request).ok()?;
    match messages.len() {
        1 => mailbox::asked(&messages.remove(0).event),
        _ => None,
    }
}

/// The stream that answers an introduction request: the log of `cid`, the logs of the
/// identifiers that act for it in the role, and the signed replies that prove their endpoints.
/// With no `cid` the request is blind and is answered for `own`. With no role, every role
/// anyone acts in for `cid` is answered. Nothing where nothing is held.
pub fn introduction(
    log: &Log,
    endpoints: &Endpoints,
    own: Option<&str>,
    cid: Option<&str>,
    role: Option<&str>,
    eid: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    let Some(cid) = cid.or(own) else {
        return Ok(None);
    };
    let roles = match role {
        Some(role) => vec![role.to_string()],
        None => endpoints.roles(cid, log)?,
    };
    let (mut logs, mut proofs): (Vec<String>, Vec<Vec<u8>>) = (vec![cid.into()], Vec::new());
    for role in &roles {
        let acting = endpoints.authorized(cid, role, log)?;
        if eid.is_some_and(|eid| !acting.iter().any(|a| a == eid)) {
            continue;
        }
        logs.extend(acting);
        proofs.extend(endpoints.proofs(cid, role, log)?);
    }
    // The identifier may itself provide an endpoint.
    proofs.extend(endpoints.location_proofs(cid)?);
    let mut out = Vec::new();
    let mut sent: Vec<&String> = Vec::new();
    for pre in &logs {
        if !sent.contains(&pre) {
            sent.push(pre);
            out.extend(replayed(log, pre, 0)?.unwrap_or_default());
        }
    }
    let mut seen: Vec<&Vec<u8>> = Vec::new();
    for proof in &proofs {
        if !seen.contains(&proof) {
            seen.push(proof);
            out.extend(proof);
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// The identifier, the role and the endpoint provider that an introduction request's path
/// names, where the path is one: `/oobi`, `/oobi/{cid}`, `/oobi/{cid}/{role}`,
/// `/oobi/{cid}/{role}/{eid}`, and the well-known forms `/.well-known/oobi/{cid}` of the
/// specification and `/.well-known/keri/oobi/{cid}` of keripy.
fn introduction_path(route: &str) -> Option<[Option<&str>; 3]> {
    let rest = ["/.well-known/keri/oobi", "/.well-known/oobi", "/oobi"]
        .iter()
        .find_map(|prefix| route.strip_prefix(prefix))?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let mut parts = rest.split('/').skip(1).filter(|p| !p.is_empty());
    let named = [parts.next(), parts.next(), parts.next()];
    parts.next().is_none().then_some(named)
}

fn serve<P: Party>(
    party: &mut P,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    let bad = |e: crate::error::Error| Response::refused(400, e);
    let route = request.route();
    match (request.method.as_str(), route) {
        ("OPTIONS", _) => Response::status(200),
        ("POST" | "PUT", "/") => {
            let messages = match carried(request) {
                Ok(messages) => messages,
                Err(refusal) => return refusal,
            };
            if messages.len() == 1 && mailbox::asked(&messages[0].event).is_some() {
                // A mailbox query is answered with what is held now: as server-sent events, or,
                // for a reader that asks for it, as a plain stream of the messages.
                let plain = request
                    .header(mailbox::ACCEPT)
                    .is_some_and(|accept| accept.contains("cesr"));
                return match reading(party.log(), &messages[0]) {
                    Ok((pre, mut topics)) if plain => {
                        let body = match mailbox.stream(&pre, &mut topics) {
                            Ok(body) => body,
                            Err(e) => return unread(e),
                        };
                        let mut response = Response::stream(body);
                        response
                            .headers
                            .push((mailbox::NEXT.into(), mailbox::places(&topics)));
                        response
                    }
                    Ok((pre, mut topics)) => {
                        let mut body = mailbox::opening();
                        match mailbox.events(&pre, &mut topics) {
                            Ok(events) => body.extend(events),
                            Err(e) => return unread(e),
                        }
                        Response {
                            status: 200,
                            headers: vec![
                                ("Content-Type".into(), mailbox::EVENT_STREAM.into()),
                                ("Cache-Control".into(), "no-cache".into()),
                            ],
                            body,
                        }
                    }
                    Err(refusal) => refusal,
                };
            }
            // A message that is refused does not stop the ones after it, as on a direct
            // connection and as keripy takes a stream: KERIA 0.4.4 puts a forwarded message
            // in one stream twice, unsigned and then signed. The request is refused only when
            // every message in it was, with the first message's reason.
            let mut out = Vec::new();
            let mut first_refusal = None;
            let mut taken_any = false;
            for message in messages {
                match take(party, endpoints, mailbox, message, false, now, &mut out) {
                    Ok(()) => taken_any = true,
                    Err(refusal) => {
                        first_refusal.get_or_insert(refusal);
                    }
                }
            }
            match (taken_any, first_refusal, out.is_empty()) {
                (false, Some(refusal), _) => refusal,
                (_, _, true) => Response::status(204),
                (_, _, false) => Response::stream(out),
            }
        }
        ("GET", "/query") => {
            let Some(pre) = request.param("pre") else {
                return Response::refused(400, "'pre' query param is required");
            };
            match request.param("typ").as_deref() {
                Some("kel") => {}
                Some(other) => {
                    return Response::refused(
                        400,
                        format!("'{other}' is not a query type answered here"),
                    )
                }
                None => return Response::refused(400, "'typ' query param is required"),
            }
            let sn = match request.param("sn").map(|sn| crate::decimal::<u128>(&sn)) {
                Some(Some(sn)) => sn,
                Some(None) => {
                    return Response::refused(400, "'sn' is not a sequence number in decimal")
                }
                None => 0,
            };
            let seen = match request.param("fn").map(|n| crate::decimal::<u128>(&n)) {
                Some(Some(seen)) => seen,
                Some(None) => {
                    return Response::refused(400, "'fn' is not a first-seen number in decimal")
                }
                None => 0,
            };
            match replayed_from(party.log(), &pre, sn, seen) {
                Ok(Some(stream)) => Response::stream(stream),
                Ok(None) => Response::refused(
                    404,
                    match seen {
                        0 => format!("no log of {pre} is held from sequence number {sn}"),
                        _ => format!("no log of {pre} is held from first-seen number {seen}"),
                    },
                ),
                Err(e) => unread(e),
            }
        }
        ("GET", route) => {
            let Some([cid, role, eid]) = introduction_path(route) else {
                return Response::refused(404, format!("nothing is served at {route}"));
            };
            let own = party.pre();
            match introduction(party.log(), endpoints, own.as_deref(), cid, role, eid) {
                Ok(Some(stream)) => Response::stream(stream),
                Ok(None) => Response::refused(404, "nothing is held for that introduction"),
                Err(e) => bad(e),
            }
        }
        (method, route) => Response::refused(405, format!("{method} is not served at {route}")),
    }
}

/// A witness's answer to a request. `now` is the time by the witness's clock, which dates the
/// replies it signs.
///
/// An event posted to `/receipts` is taken as from a local source: the witness signs it. Who may
/// post there is for the operator to settle: with a list of identifiers
/// ([`Witness::serve_only`]), or with codes ([`crate::codes`]), where the request's
/// `Authorization` header must hold a valid code for the event's identifier and an event
/// without one is held as from a remote source. Where the witness's own key does not sign, the
/// answer is `503`, and the event is receipted when it is posted again. A witness that requires
/// codes answers `POST /aids`, where an admitted controller gets its secret ([`aids`]).
pub fn witness(
    witness: &mut Witness,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    #[cfg(feature = "codes")]
    {
        witness.present(request.header("Authorization"), now);
        let response = match (request.method.as_str(), request.route()) {
            ("POST", "/aids") => aids(witness, endpoints, request),
            _ => witness_answer(witness, endpoints, mailbox, request, now),
        };
        witness.present(None, now);
        match witness.admissions(endpoints, now) {
            Ok(_) => response,
            Err(e) => unread(e),
        }
    }
    #[cfg(not(feature = "codes"))]
    witness_answer(witness, endpoints, mailbox, request, now)
}

/// The fields of a form, as `multipart/form-data` (keripy's client sends `POST /aids` so) or
/// as a JSON object of text.
/// The fields of a form, by name. They are wiped when dropped: one may be a secret.
#[cfg(feature = "codes")]
type Fields = BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>;

#[cfg(feature = "codes")]
fn form(request: &Request) -> std::result::Result<Fields, Response> {
    let kind = request.header("Content-Type").unwrap_or("");
    let mut fields = BTreeMap::new();
    if kind.starts_with("application/json") {
        let value = serde_json::from_slice(&request.body)
            .map(crate::wipe::Json)
            .map_err(|e| Response::refused(400, format!("the body is not JSON: {e}")))?;
        for (name, value) in value.as_object().into_iter().flatten() {
            if let Some(text) = value.as_str() {
                fields.insert(name.clone(), text.as_bytes().to_vec().into());
            }
        }
        return Ok(fields);
    }
    let boundary = kind
        .split(';')
        .find_map(|part| part.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
        .ok_or_else(|| Response::refused(415, "a form is multipart/form-data or JSON"))?;
    let delimiter = format!("--{boundary}").into_bytes();
    let body = &request.body;
    let find = |from: usize, what: &[u8]| {
        body.get(from..)?
            .windows(what.len())
            .position(|w| w == what)
            .map(|at| at + from)
    };
    let mut at =
        find(0, &delimiter).ok_or_else(|| Response::refused(400, "the form has no parts"))?;
    loop {
        let start = at + delimiter.len();
        if body.get(start..start + 2) == Some(b"--") {
            break;
        }
        let Some(end) = find(start, &delimiter) else {
            break;
        };
        let part = &body[start..end];
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let split = part.windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(split) = split {
            let head = String::from_utf8_lossy(&part[..split]);
            let name = head.lines().find_map(|line| {
                let (field, value) = line.split_once(':')?;
                if !field.trim().eq_ignore_ascii_case("content-disposition") {
                    return None;
                }
                value.split(';').find_map(|p| {
                    p.trim()
                        .strip_prefix("name=")
                        .map(|n| n.trim_matches('"').to_string())
                })
            });
            if let Some(name) = name {
                fields.insert(name, part[split + 4..].to_vec().into());
            }
        }
        at = end;
    }
    Ok(fields)
}

/// The key state of a signed inception (`icp` or `dip`), whose controller signatures meet its
/// threshold. The delegator's seal of a `dip` is not asked for here.
#[cfg(feature = "codes")]
fn signed_inception(message: &Message) -> crate::error::Result<crate::kel::KeyState> {
    if !matches!(message.event.ilk(), "icp" | "dip") {
        return crate::error::err("the log does not begin with an inception");
    }
    let state = Log::new().state_after(message)?;
    let mut signed = Vec::new();
    for signature in &message.signatures {
        let Some(key) = state.keys.get(signature.index as usize) else {
            return crate::error::err(format!("no key at index {}", signature.index));
        };
        if !crate::keys::verify(key, &message.event.raw, &signature.raw)? {
            return crate::error::err(format!(
                "the signature of key {} does not verify",
                signature.index
            ));
        }
        signed.push(signature.index);
    }
    if !state.threshold.satisfied_by(&signed) {
        return crate::error::err("the signatures do not meet the signing threshold");
    }
    Ok(state)
}

/// `POST /aids`, as the KERI Foundation's witness answers it: a form with the controller's log
/// in `kel` (its inception is read), `delkel` for a delegator's log (not needed here), and
/// `secret` for a secret of the controller's own. Where the operator admitted the identifier
/// and its inception is signed, the answer is `{"totp", "oobi"}`, with `totps`
/// for an identifier of several keys ([`crate::codes::Codes::issue`]).
#[cfg(feature = "codes")]
pub fn aids(witness: &mut Witness, endpoints: &Endpoints, request: &Request) -> Response {
    if !witness.codes.required() {
        return Response::refused(404, "this witness does not use codes");
    }
    let fields = match form(request) {
        Ok(fields) => fields,
        Err(refusal) => return refusal,
    };
    let Some(kel) = fields.get("kel") else {
        return Response::refused(400, "the form has no 'kel'");
    };
    let message = match Message::parse_bytes(kel) {
        Ok(mut messages) if !messages.is_empty() => messages.remove(0),
        Ok(_) => return Response::refused(400, "'kel' holds no event"),
        Err(e) => return Response::refused(400, e),
    };
    let state = match signed_inception(&message) {
        Ok(state) => state,
        Err(e) => {
            return Response::refused(400, format!("KEL part not valid inception event: {e}"))
        }
    };
    // As in witopnet, the inception need not name this witness: an identifier may add it by
    // rotation, and the rotation that adds it is the first event that needs a code.
    let own = witness.pre().to_string();
    if !witness.codes.is_admitted(&state.pre) {
        return Response::refused(400, format!("{} is not valid for this witness", state.pre));
    }
    let secret = match fields.get("secret").map(|s| crate::wipe::ascii(s)) {
        Some(Some(secret)) => Some(secret),
        Some(None) => return Response::refused(400, "'secret' is not text"),
        None => None,
    };
    let issued = match witness.codes.issue(
        &own,
        &state.pre,
        &state.keys,
        secret.as_ref().map(|s| s.as_str()),
    ) {
        Ok(issued) => issued,
        Err(e) => return Response::refused(400, e),
    };
    let locations = match endpoints.locations(&own) {
        Ok(locations) => locations,
        Err(e) => return unread(e),
    };
    let Some(url) = ["https", "http"]
        .iter()
        .find_map(|scheme| locations.iter().find(|l| l.scheme == *scheme))
        .map(|l| l.url.trim_end_matches('/').to_string())
    else {
        return Response::refused(400, format!("{own} does not have any controller endpoints"));
    };
    let mut body = serde_json::json!({
        "totp": issued.totp,
        "oobi": format!("{url}/oobi/{own}/controller"),
    });
    if !issued.totps.is_empty() {
        body["totps"] = serde_json::json!(issued.totps);
    }
    Response {
        status: 200,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

/// A witness's answer on its admission port, which its operator keeps off the public network,
/// as the KERI Foundation's witness keeps its boot server. (An operator that reaches the
/// witness only over the public network signs its admissions instead:
/// [`crate::endpoint::Endpoints::admission_reply`].) `POST /witnesses` with
/// `{"aid": <identifier>}` admits a controller and answers `{"cid", "eid", "oobis"}`;
/// `DELETE /witnesses/{identifier}` withdraws one and its secret (witopnet names the witness
/// there, since it gives each controller a witness of its own; this witness is shared);
/// `GET /witnesses` lists those admitted; `GET /health` answers `204`. `urls` are the
/// witness's own.
#[cfg(feature = "codes")]
pub fn witness_admission(
    witness: &mut Witness,
    request: &Request,
    urls: &[String],
    now: &str,
) -> Response {
    let json = |status: u16, body: Value| Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    };
    let own = witness.pre().to_string();
    match (request.method.as_str(), request.route()) {
        ("GET", "/health") => Response::status(204),
        ("POST", "/witnesses") => {
            let aid = serde_json::from_slice::<Value>(&request.body)
                .ok()
                .and_then(|v| v.get("aid")?.as_str().map(String::from));
            let Some(aid) = aid.filter(|aid| crate::cesr::decode(aid).is_ok()) else {
                return Response::refused(400, "the body is {\"aid\": <an identifier>}");
            };
            witness.codes.admit(&aid, now);
            let oobis: Vec<String> = urls
                .iter()
                .map(|url| format!("{}/oobi/{own}/controller", url.trim_end_matches('/')))
                .collect();
            json(
                200,
                serde_json::json!({ "cid": aid, "eid": own, "oobis": oobis }),
            )
        }
        ("GET", "/witnesses") => {
            let admitted: Vec<Value> = witness
                .codes
                .admitted()
                .map(|(pre, at)| {
                    serde_json::json!({ "aid": pre, "admitted": at, "registered": witness.codes.has_secret(pre) })
                })
                .collect();
            json(200, Value::Array(admitted))
        }
        ("DELETE", route) if route.starts_with("/witnesses/") => {
            let aid = &route["/witnesses/".len()..];
            match witness.codes.withdraw(aid) {
                true => Response::status(204),
                false => Response::refused(404, format!("{aid} is not admitted")),
            }
        }
        (method, route) => Response::refused(405, format!("{method} is not served at {route}")),
    }
}

fn witness_answer(
    witness: &mut Witness,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    match (request.method.as_str(), request.route()) {
        ("POST", "/receipts") => {
            let message = match carried(request) {
                Ok(mut messages) => messages.remove(0),
                Err(refusal) => return refusal,
            };
            let ilk = message.event.ilk().to_string();
            if !is_key_event(&ilk) {
                return Response::refused(400, format!("invalid event type ({ilk})for receipting"));
            }
            match witness.witnessed(message, Source::Local) {
                Ok(Witnessed::Receipt(receipt)) => match receipt.encode_bytes() {
                    Ok(bytes) => Response::stream(bytes),
                    Err(e) => Response::refused(400, e),
                },
                Ok(Witnessed::Waits(_)) => Response::status(202),
                Ok(Witnessed::NoCode) => Response::refused(
                    401,
                    "the event needs a valid code in the Authorization header",
                ),
                Ok(Witnessed::NotServed) => Response::refused(
                    403,
                    format!(
                        "{} does not serve the identifier of the event",
                        witness.pre()
                    ),
                ),
                Ok(Witnessed::NotWitness) => Response::refused(
                    400,
                    format!("{} is not a witness of the event", witness.pre()),
                ),
                Ok(Witnessed::Discarded) => Response::refused(
                    409,
                    "another version of the event was seen first at that place",
                ),
                Err(fault) => faulty(fault),
            }
        }
        ("GET", "/receipts") => {
            let Some(pre) = request.param("pre") else {
                return Response::refused(400, "query param 'pre' is required");
            };
            let sn = match (request.param("sn"), request.param("said")) {
                (Some(sn), _) => match crate::decimal::<u128>(&sn) {
                    Some(sn) => Ok(sn),
                    None => {
                        return Response::refused(400, "'sn' is not a sequence number in decimal")
                    }
                },
                (None, Some(said)) => Err(said),
                (None, None) => {
                    return Response::refused(400, "either 'sn' or 'said' query param is required")
                }
            };
            witnessed(witness, &pre, sn).unwrap_or_else(unread)
        }
        ("GET", "/query") if request.param("typ").as_deref() == Some("tel") => {
            registry_query(request, &witness.tel, &witness.log)
        }
        _ => serve(witness, endpoints, mailbox, request, now),
    }
}

/// The answer to `GET /receipts` for the event of `pre` at a sequence number or with a digest.
fn witnessed(
    witness: &Witness,
    pre: &str,
    event: std::result::Result<u128, String>,
) -> Result<Response> {
    let Some(kel) = witness.log.read(pre)? else {
        return Ok(Response::refused(404, format!("no log of {pre} is held")));
    };
    let not_found = Response::refused(404, format!("event for {pre} not found"));
    let sn = match event {
        Ok(sn) => Some(sn),
        Err(said) => kel.sn_of(&said)?,
    };
    let Some(sn) = sn else {
        return Ok(not_found);
    };
    let Some(state) = kel.state_at(sn)? else {
        return Ok(not_found);
    };
    if !state.witnesses.iter().any(|w| w == witness.pre()) {
        return Ok(Response::refused(
            400,
            format!("{} is not a witness of the event", witness.pre()),
        ));
    }
    match witness.receipts(pre, sn)? {
        Some(receipts) => Ok(Response::stream(receipts.encode_bytes()?)),
        None => Ok(not_found),
    }
}

/// A watcher's answer to a request. It takes what it is sent as any validator does, keeps the
/// first version it sees, and answers queries and introduction requests from what it holds.
///
/// `GET /duplicity?pre={identifier}` is answered with the evidence its juror holds against
/// the identifier ([`evidence_stream`]), and with `204` where it holds none. Evidence is given
/// to a watcher as any stream is, with `PUT /`: it takes the two versions in as it would from
/// anyone, and keeps as evidence only what its own logs then show as a fork.
pub fn watcher(
    watcher: &mut Watcher,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    match (request.method.as_str(), request.route()) {
        ("GET", "/duplicity") => {
            let Some(pre) = request.param("pre") else {
                return Response::refused(400, "'pre' query param is required");
            };
            let evidence = watcher.juror.evidence(&pre);
            match evidence.and_then(|evidence| evidence_stream(&evidence)) {
                Ok(stream) if stream.is_empty() => Response::status(204),
                Ok(stream) => Response::stream(stream),
                Err(e) => unread(e),
            }
        }
        _ => serve(watcher, endpoints, mailbox, request, now),
    }
}

/// The request for the evidence of duplicity a watcher holds against an identifier.
pub fn duplicity_query(pre: &str) -> Request {
    Request::get(&format!("/duplicity?pre={pre}"))
}

/// Evidence as a stream: for each piece, the version first seen and then the other, each
/// with its signatures and receipts.
pub fn evidence_stream(evidence: &[Evidence]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for one in evidence {
        out.extend(one.held.encode_bytes()?);
        out.extend(one.other.encode_bytes()?);
    }
    Ok(out)
}

/// The evidence in a watcher's answer to [`duplicity_query`]: none for `204`. Each piece is
/// two versions of one event; nothing in it is checked here, since a judge weighs evidence
/// against logs of its own ([`crate::watch::judge`]).
pub fn evidence(response: &Response) -> Result<Vec<Evidence>> {
    if response.status == 204 {
        return Ok(Vec::new());
    }
    let mut messages = messages(response)?.into_iter();
    let mut out = Vec::new();
    while let Some(held) = messages.next() {
        let Some(other) = messages.next() else {
            return err("a piece of evidence is two versions of one event, and one is missing");
        };
        if held.event.pre() != other.event.pre() || held.event.sn()? != other.event.sn()? {
            return err("the two events of a piece of evidence are not at one place in one log");
        }
        out.push(Evidence {
            pre: held.event.pre().to_string(),
            sn: held.event.sn()?,
            held,
            other,
        });
    }
    Ok(out)
}

/// The answer to keripy's request for a registry, `GET /query?typ=tel&reg={registry}`, with
/// `vcid={credential}` for one credential's events, and to [`registry_page`].
fn registry_query(request: &Request, tel: &tel::Registries, log: &Log) -> Response {
    let Some(registry) = request.param("reg") else {
        return Response::refused(400, "'reg' query param is required");
    };
    let limit = match request.param("limit").map(|n| crate::decimal::<usize>(&n)) {
        Some(Some(limit)) if limit > 0 => Some(limit),
        Some(_) => return Response::refused(400, "'limit' is not a count in decimal, from 1"),
        None => None,
    };
    let (credential, after) = (request.param("vcid"), request.param("after"));
    let page = credential.is_none() && (limit.is_some() || after.is_some());
    let found = match page {
        true => tel.replay_page(
            &registry,
            after.as_deref(),
            limit.unwrap_or(usize::MAX),
            log,
        ),
        false => tel
            .replay(&registry, credential.as_deref(), log)
            .map(|messages| (!messages.is_empty()).then_some(messages)),
    };
    let encoded = found.and_then(|messages| {
        let encode = |messages: Vec<Message>| {
            let mut out = Vec::new();
            for message in messages {
                out.extend(message.encode_bytes()?);
            }
            Ok(out)
        };
        messages.map(encode).transpose()
    });
    match encoded {
        Ok(Some(stream)) => Response::stream(stream),
        Ok(None) => Response::refused(404, format!("no registry {registry} is held")),
        Err(e) => unread(e),
    }
}

/// The answer of a registrar or an observer of credential registries. It takes key events and
/// registry events as any validator does and answers for what it holds:
///
/// - `GET /query?typ=tel&reg={registry}&vcid={credential}`, keripy's request, with the
///   registry's events as a stream of messages: those of one credential, or of all where
///   `vcid` is left out, or a part at a time ([`registry_page`]);
/// - `GET /registry/{rd}`, with the events of a registry of the ACDC specification as a stream
///   of their bodies, and `PUT /registry` to hand it such a stream;
/// - `GET /registry/{rd}/proofs`, with the Merkle proofs of the events that were anchored
///   under a root, as JSON by sequence number in hex, and `PUT /registry/{rd}/proofs` to hand
///   it such proofs ahead of the stream they belong to.
///
/// Who may send it events is the operator's to settle: an observer takes them from the
/// registrars it follows, and a registrar from its issuers.
pub fn observer(
    observer: &mut Observer,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    let route = request.route();
    match (request.method.as_str(), route) {
        ("GET", "/query") if request.param("typ").as_deref() == Some("tel") => {
            registry_query(request, &observer.tel, &observer.log)
        }
        ("PUT", "/registry") => match observer.take_stream(&request.body) {
            Ok(_) => Response::status(204),
            Err(e) => Response::refused(400, e),
        },
        ("PUT", route) if route.starts_with("/registry/") && route.ends_with("/proofs") => {
            let rd = route
                .trim_start_matches("/registry/")
                .trim_end_matches("/proofs");
            match observer.take_proofs(rd, &request.body) {
                Ok(_) => Response::status(204),
                Err(e) => Response::refused(400, e),
            }
        }
        ("GET", route) if route.starts_with("/registry/") && route.ends_with("/proofs") => {
            let rd = route
                .trim_start_matches("/registry/")
                .trim_end_matches("/proofs");
            match observer.proofs(rd) {
                Ok(Some(body)) => Response {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body,
                },
                Ok(None) => Response::refused(404, format!("no registry {rd} is held")),
                Err(e) => unread(e),
            }
        }
        ("GET", route) if route.starts_with("/registry/") => {
            let rd = route.trim_start_matches("/registry/");
            match observer.stream(rd) {
                Ok(Some(stream)) => Response::stream(stream),
                Ok(None) => Response::refused(404, format!("no registry {rd} is held")),
                Err(e) => unread(e),
            }
        }
        _ => serve(observer, endpoints, mailbox, request, now),
    }
}

/// What an observer or a registrar of credential registries sends back on a direct connection.
pub fn observer_stream(
    observer: &mut Observer,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    bytes: &[u8],
    now: &str,
) -> Vec<u8> {
    direct(observer, endpoints, mailbox, bytes, now)
}

/// A ledger registrar's answer to a request. An event posted to `/receipts`, or to `/` where
/// it names the registrar as a backer, is registered: the registrar holds it and owes its
/// ledger an entry ([`Registrar::due`]), which the service writes and reports. The answer to
/// `/receipts` is `202` with the entry as JSON, since the anchoring follows the answer.
pub fn registrar(
    registrar: &mut Registrar,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    request: &Request,
    now: &str,
) -> Response {
    match (request.method.as_str(), request.route()) {
        ("POST", "/receipts") => {
            let message = match carried(request) {
                Ok(mut messages) => messages.remove(0),
                Err(refusal) => return refusal,
            };
            match registrar.register(message, Source::Local) {
                Ok(Registered::Anchor(entry)) => {
                    let body = serde_json::json!({
                        "i": entry.pre,
                        "s": format!("{:x}", entry.sn),
                        "d": entry.said,
                    });
                    Response {
                        status: 202,
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body: body.to_string().into_bytes(),
                    }
                }
                Ok(Registered::Waits(_)) => Response::status(202),
                Ok(Registered::NotRegistrar) => Response::refused(
                    400,
                    format!("{} is not a registrar of the event", registrar.pre()),
                ),
                Ok(Registered::Discarded) => Response::refused(
                    409,
                    "another version of the event was seen first at that place",
                ),
                Err(e) => Response::refused(400, e),
            }
        }
        _ => serve(registrar, endpoints, mailbox, request, now),
    }
}

fn direct<P: Party>(
    party: &mut P,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    bytes: &[u8],
    now: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    for message in Message::parse_bytes(bytes).unwrap_or_default() {
        // A message that is refused is dropped: a stream has no place for a refusal.
        // So is one the party's own key did not sign for: its sender gets nothing back, and
        // sends it again.
        let _ = take(party, endpoints, mailbox, message, true, now, &mut out);
    }
    out
}

/// What a witness sends back on a direct connection, such as TCP, for the stream it was sent:
/// its receipt for each key event it signs, and the answer to each query. A key event on a
/// direct connection is taken as from a local source, as one posted to `/receipts` is.
pub fn witness_stream(
    witness: &mut Witness,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    bytes: &[u8],
    now: &str,
) -> Vec<u8> {
    let back = direct(witness, endpoints, mailbox, bytes, now);
    // An admission that could not be read is acted on after the next request, whose answer says
    // so where it cannot be read again.
    #[cfg(feature = "codes")]
    let _ = witness.admissions(endpoints, now);
    back
}

/// What a watcher sends back on a direct connection for the stream it was sent: the answer to
/// each query.
pub fn watcher_stream(
    watcher: &mut Watcher,
    endpoints: &mut Endpoints,
    mailbox: &mut Mailbox,
    bytes: &[u8],
    now: &str,
) -> Vec<u8> {
    direct(watcher, endpoints, mailbox, bytes, now)
}
