//! Messages over HTTP and HTTPS, as `tsp_sdk` sends and receives them: a message is the body
//! of a `POST` to the receiver's address, and a server gives a subscriber its messages as
//! server-sent events, each the message in unpadded URL-safe Base64 under an id that grows.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use openkeri::Result;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{failed, Address, Arrival, Event, Limits, Scheme, Transport, MAX_MESSAGE};

/// The most bytes of one line of events: a message of the greatest length in Base64, and
/// the name of its field.
const MAX_LINE: usize = MAX_MESSAGE / 3 * 4 + 64;

/// Sends a request to `address` and gives the answer's head and its body, unread.
async fn request(
    transport: &Transport,
    address: &Address,
    request: hyper::Request<Full<Bytes>>,
) -> Result<hyper::Response<Incoming>> {
    let limit = transport.limits.send;
    let work = async {
        let opening = TcpStream::connect((address.host.as_str(), address.port));
        let tcp = match opening.await {
            Ok(tcp) => tcp,
            Err(e) => return failed("no connection", format!("{address}: {e}")),
        };
        let _ = tcp.set_nodelay(true);
        match address.scheme {
            Scheme::Https => {
                let Ok(name) = ServerName::try_from(address.host.clone()) else {
                    return failed("not a host name", &address.host);
                };
                let connector = TlsConnector::from(transport.client.clone());
                match connector.connect(name, tcp).await {
                    Ok(tls) => over(TokioIo::new(tls), request).await,
                    Err(e) => failed("the TLS handshake failed", e),
                }
            }
            _ => over(TokioIo::new(tcp), request).await,
        }
    };
    match timeout(limit, work).await {
        Ok(answer) => answer,
        Err(_) => failed("no answer in time", address),
    }
}

async fn over<I>(io: I, request: hyper::Request<Full<Bytes>>) -> Result<hyper::Response<Incoming>>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(e) => return failed("the connection failed", e),
    };
    // The connection lives as long as the answer's body is read.
    tokio::spawn(async move {
        let _ = connection.await;
    });
    match sender.send_request(request).await {
        Ok(answer) => Ok(answer),
        Err(e) => failed("the request failed", e),
    }
}

/// Posts one message to `address`. Any success status is success, as in `tsp_sdk`.
pub(crate) async fn post(transport: &Transport, address: &Address, message: &[u8]) -> Result<()> {
    let outgoing = hyper::Request::builder()
        .method("POST")
        .uri(address.path.as_str())
        .header("Host", address.authority())
        .header("Content-Type", "application/octet-stream")
        .body(Full::new(Bytes::copy_from_slice(message)));
    let outgoing = match outgoing {
        Ok(outgoing) => outgoing,
        Err(e) => return failed("the request cannot be made", e),
    };
    let answer = request(transport, address, outgoing).await?;
    let status = answer.status();
    // What the server answers with is not a message: a little of it is read and dropped,
    // so that the connection ends in order.
    let body = Limited::new(answer.into_body(), 64 * 1024).collect();
    let _ = timeout(transport.limits.send, body).await;
    match status.is_success() {
        true => Ok(()),
        false => failed("the server did not take the message", status),
    }
}

/// Serves a listener: the body of each `POST` is given as a message, with its path.
pub(crate) async fn listen(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    limits: Limits,
    arrived: mpsc::Sender<Arrival>,
) {
    let places = Arc::new(Semaphore::new(limits.connections));
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = connections.join_next() => continue,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let peer = peer.to_string();
        let Ok(place) = places.clone().try_acquire_owned() else {
            drop(stream);
            if arrived
                .send(Arrival::Event(Event::Full { peer }))
                .await
                .is_err()
            {
                return;
            }
            continue;
        };
        let (acceptor, arrived) = (acceptor.clone(), arrived.clone());
        connections.spawn(async move {
            let service = {
                let (peer, arrived) = (peer.clone(), arrived.clone());
                service_fn(move |incoming| take(incoming, peer.clone(), arrived.clone(), limits))
            };
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(limits.message);
            let served = async {
                match acceptor {
                    None => drop(http.serve_connection(TokioIo::new(stream), service).await),
                    Some(acceptor) => {
                        match timeout(limits.message, acceptor.accept(stream)).await {
                            Ok(Ok(stream)) => {
                                drop(http.serve_connection(TokioIo::new(stream), service).await)
                            }
                            Ok(Err(e)) => return Some(format!("the TLS handshake failed: {e}")),
                            Err(_) => return Some("no TLS handshake in time".to_string()),
                        }
                    }
                }
                None
            };
            if let Some(why) = served.await {
                let _ = arrived
                    .send(Arrival::Event(Event::Dropped { peer, why }))
                    .await;
            }
            drop(place);
        });
    }
}

fn answer(status: u16) -> std::result::Result<hyper::Response<Full<Bytes>>, Infallible> {
    let mut response = hyper::Response::new(Full::new(Bytes::new()));
    *response.status_mut() = hyper::StatusCode::from_u16(status).expect("a status of HTTP");
    Ok(response)
}

/// One request: a `POST` with a body is a message, and anything else is refused with the
/// status HTTP has for it.
async fn take(
    incoming: hyper::Request<Incoming>,
    peer: String,
    arrived: mpsc::Sender<Arrival>,
    limits: Limits,
) -> std::result::Result<hyper::Response<Full<Bytes>>, Infallible> {
    let dropped = |status: u16, why: &str| {
        let event = Event::Dropped {
            peer: peer.clone(),
            why: why.to_string(),
        };
        let arrived = arrived.clone();
        async move {
            let _ = arrived.send(Arrival::Event(event)).await;
            answer(status)
        }
    };
    if incoming.method() != hyper::Method::POST {
        return dropped(405, "a message is posted, and this request is not a POST").await;
    }
    // A body that gives a length over the limit is refused before any of it is read.
    if incoming.body().size_hint().lower() > MAX_MESSAGE as u64 {
        return dropped(413, "the body is longer than is read").await;
    }
    let path = incoming
        .uri()
        .path_and_query()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let body = Limited::new(incoming.into_body(), MAX_MESSAGE).collect();
    let bytes = match timeout(limits.message, body).await {
        Ok(Ok(body)) => body.to_bytes().to_vec(),
        Ok(Err(_)) => {
            return dropped(413, "the body is longer than is read, or it was cut short").await
        }
        Err(_) => return dropped(408, "the body was not whole in time").await,
    };
    if bytes.is_empty() {
        return dropped(400, "a body of no bytes is no message").await;
    }
    let message = Arrival::Message {
        bytes,
        peer: peer.clone(),
        path: Some(path),
        id: None,
    };
    match arrived.send(message).await {
        Ok(()) => answer(200),
        // No one receives any more.
        Err(_) => answer(503),
    }
}

/// Asks the server at `address` for its events. Gives the answer's body once the server
/// has answered that events follow.
pub(crate) async fn subscribe(
    transport: &Transport,
    address: &Address,
    after: Option<u64>,
) -> Result<Incoming> {
    let mut outgoing = hyper::Request::builder()
        .method("GET")
        .uri(address.path.as_str())
        .header("Host", address.authority())
        .header("Accept", "text/event-stream")
        .header("Cache-Control", "no-store");
    if let Some(after) = after {
        outgoing = outgoing.header("Last-Event-ID", after.to_string());
    }
    let outgoing = match outgoing.body(Full::new(Bytes::new())) {
        Ok(outgoing) => outgoing,
        Err(e) => return failed("the request cannot be made", e),
    };
    let answer = request(transport, address, outgoing).await?;
    if answer.status() != hyper::StatusCode::OK {
        return failed("the server gave no events", answer.status());
    }
    let kind = answer.headers().get("content-type");
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or("");
    let kind = kind.split(';').next().unwrap_or("").trim();
    if !kind.eq_ignore_ascii_case("text/event-stream") {
        return failed("the server answered with something other than events", kind);
    }
    Ok(answer.into_body())
}

/// One event as it is put together from its lines.
#[derive(Default)]
struct Pending {
    data: Option<String>,
    id: Option<String>,
}

/// The events of a stream, read as its bytes come: the part of a subscription that parses.
pub(crate) struct Events {
    peer: String,
    last: Option<u64>,
    buffer: Vec<u8>,
    pending: Pending,
}

impl Events {
    pub(crate) fn new(peer: String, after: Option<u64>) -> Self {
        Self {
            peer,
            last: after,
            buffer: Vec::new(),
            pending: Pending::default(),
        }
    }

    /// Takes more bytes of the stream and gives what the events that are now whole give.
    /// An error is a line, or the data of one event, longer than a message can be: the
    /// stream is read no further.
    pub(crate) fn feed(
        &mut self,
        bytes: &[u8],
        arrivals: &mut Vec<Arrival>,
    ) -> std::result::Result<(), String> {
        self.buffer.extend_from_slice(bytes);
        // Whole lines are taken off the front. A line ends with a line feed, a carriage
        // return, or both; a carriage return at the very end waits for what follows it.
        let mut from = 0;
        while let Some(length) = self.buffer[from..]
            .iter()
            .position(|b| *b == b'\n' || *b == b'\r')
        {
            let end = from + length;
            if self.buffer[end] == b'\r' && end + 1 == self.buffer.len() {
                break;
            }
            let both = self.buffer[end] == b'\r' && self.buffer[end + 1] == b'\n';
            let line = &self.buffer[from..end];
            from = end + 1 + usize::from(both);
            if !line.is_empty() {
                field(&mut self.pending, line);
                let held = self.pending.data.as_ref().map_or(0, String::len);
                if held > MAX_LINE {
                    return Err("the data of an event is longer than a message can be".into());
                }
                continue;
            }
            // An empty line ends an event.
            let event = std::mem::take(&mut self.pending);
            arrivals.extend(dispatch(event, &self.peer, &mut self.last));
        }
        self.buffer.drain(..from);
        match self.buffer.len() > MAX_LINE {
            true => Err("a line of the stream is longer than a message can be".into()),
            false => Ok(()),
        }
    }
}

/// Reads the events of a subscription and gives the message of each.
pub(crate) async fn read_events(
    mut stream: Incoming,
    address: Address,
    after: Option<u64>,
    arrived: mpsc::Sender<Arrival>,
) {
    let mut events = Events::new(address.authority(), after);
    let mut arrivals = Vec::new();
    let why = loop {
        let part = match stream.frame().await {
            Some(Ok(frame)) => frame,
            Some(Err(e)) => break format!("the stream failed: {e}"),
            None => break "the server closed the stream".to_string(),
        };
        let Some(data) = part.data_ref() else {
            continue;
        };
        let fault = events.feed(data, &mut arrivals).err();
        for arrival in arrivals.drain(..) {
            if arrived.send(arrival).await.is_err() {
                return;
            }
        }
        if let Some(why) = fault {
            break why;
        }
    };
    let _ = arrived.send(Arrival::Event(Event::Ended { why })).await;
}

/// Takes one line into the event: its data and its id. A comment, another field and a line
/// that is not text are passed over, as the format of server-sent events has it.
fn field(pending: &mut Pending, line: &[u8]) {
    let Ok(line) = std::str::from_utf8(line) else {
        return;
    };
    let (name, value) = match line.split_once(':') {
        Some((name, value)) => (name, value.strip_prefix(' ').unwrap_or(value)),
        None => (line, ""),
    };
    match name {
        "data" => match &mut pending.data {
            Some(data) => {
                data.push('\n');
                data.push_str(value);
            }
            None => pending.data = Some(value.to_string()),
        },
        "id" => pending.id = Some(value.to_string()),
        _ => {}
    }
}

/// What an event gives: its message, a report that it was dropped, or nothing where it has
/// no data or was given before.
fn dispatch(event: Pending, peer: &str, last: &mut Option<u64>) -> Option<Arrival> {
    let data = event.data?;
    let dropped = |why: &str| {
        Some(Arrival::Event(Event::Dropped {
            peer: peer.to_string(),
            why: why.to_string(),
        }))
    };
    // An id is a number that grows. One that is no number is no id.
    let id = event
        .id
        .and_then(|id| match id.bytes().all(|b| b.is_ascii_digit()) {
            true => id.parse::<u64>().ok(),
            false => None,
        });
    if let (Some(id), Some(seen)) = (id, *last) {
        if id <= seen {
            return None;
        }
    }
    let Some(bytes) = unbase64(&data) else {
        return dropped("the data of an event is not unpadded URL-safe Base64");
    };
    if bytes.is_empty() {
        return dropped("an event of no bytes is no message");
    }
    if id.is_some() {
        *last = id;
    }
    Some(Arrival::Message {
        bytes,
        peer: peer.to_string(),
        path: None,
        id,
    })
}

/// The bytes of unpadded URL-safe Base64. `None` for any other character, a length no
/// encoding has, or bits set past the last byte.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut held, mut bits) = (0u32, 0u32);
    for character in text.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        held = (held << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    match held {
        0 => Some(bytes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::unbase64;

    #[test]
    fn unpadded_url_safe_base64_is_read_and_nothing_else() {
        assert_eq!(unbase64(""), Some(vec![]));
        assert_eq!(unbase64("AA"), Some(vec![0]));
        assert_eq!(unbase64("_-8"), Some(vec![0xff, 0xef]));
        assert_eq!(unbase64("aGVsbG8"), Some(b"hello".to_vec()));
        assert_eq!(unbase64("aGVsbG8h"), Some(b"hello!".to_vec()));
        // A length no encoding has, padding, the other alphabet, and bits past the end.
        assert_eq!(unbase64("A"), None);
        assert_eq!(unbase64("aGVsbG8="), None);
        assert_eq!(unbase64("+/8"), None);
        assert_eq!(unbase64("AB"), None);
        assert_eq!(unbase64("aGVsbG9"), None);
        assert_eq!(unbase64("aGVs bG8"), None);
    }
}
