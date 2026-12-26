//! Messages over each transport, from this crate's sender to its receiver, and against a
//! peer written here byte by byte: what goes on the wire is the form `tsp_sdk` reads, and
//! each fault of a peer is refused and reported.

use std::time::Duration;

use openkeri_tsp_net::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use openkeri_tsp_net::rustls::RootCertStore;
use openkeri_tsp_net::{
    Address, Arrival, Event, Limits, Receiver, Scheme, Transport, LIMITS, MAX_MESSAGE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// A certificate for `localhost`, signed by itself, and its key: the pair openkeri-net's
/// tests use.
const CERTIFICATE: &[u8] = include_bytes!("data/localhost.cert.der");
const KEY: &[u8] = include_bytes!("data/localhost.key.der");

const SOON: Duration = Duration::from_secs(10);

/// A transport that shows the test certificate and trusts it.
fn secure() -> Transport {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CERTIFICATE.to_vec()))
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()));
    Transport::with_roots(roots)
        .identity(vec![CertificateDer::from(CERTIFICATE.to_vec())], key)
        .unwrap()
}

fn refused<T>(result: openkeri::Result<T>, why: &str) {
    match result {
        Ok(_) => panic!("taken, and expected to be refused for: {why}"),
        Err(e) => assert!(e.0.contains(why), "refused for: {}\nexpected: {why}", e.0),
    }
}

async fn next(receiver: &mut Receiver) -> Arrival {
    timeout(SOON, receiver.next())
        .await
        .expect("something arrives in time")
        .expect("the receiver has not ended")
}

async fn message(receiver: &mut Receiver) -> (Vec<u8>, Option<String>, Option<u64>) {
    match next(receiver).await {
        Arrival::Message {
            bytes, path, id, ..
        } => (bytes, path, id),
        Arrival::Event(event) => panic!("an event where a message was expected: {event:?}"),
    }
}

async fn dropped(receiver: &mut Receiver) -> String {
    match next(receiver).await {
        Arrival::Event(Event::Dropped { why, .. }) => why,
        other => panic!("{other:?}"),
    }
}

/// Nothing more arrives for a moment.
async fn quiet(receiver: &mut Receiver) {
    let more = timeout(Duration::from_millis(200), receiver.next()).await;
    assert!(more.is_err(), "{more:?}");
}

fn port(receiver: &Receiver) -> u16 {
    receiver.local().unwrap().port()
}

#[test]
fn an_address_is_a_url_of_one_of_four_schemes() {
    let read = |url: &str| Address::parse(url).unwrap();
    let a = read("tcp://example.com:4000");
    assert_eq!(
        (a.scheme, a.host.as_str(), a.port, a.path.as_str()),
        (Scheme::Tcp, "example.com", 4000, "/")
    );
    assert_eq!(a.to_string(), "tcp://example.com:4000");
    assert_eq!(read("tls://127.0.0.1:1/").scheme, Scheme::Tls);
    // The port of HTTP and of HTTPS is the scheme's own where none is given.
    let a = read("http://example.com/transport/did:peer:4zQm?x=1");
    assert_eq!(
        (a.port, a.path.as_str()),
        (80, "/transport/did:peer:4zQm?x=1")
    );
    assert_eq!(read("https://example.com").port, 443);
    assert_eq!(read("https://example.com:8443/a").port, 8443);
    assert_eq!(read("http://example.com?x=1").path, "/?x=1");
    // An IPv6 address is in brackets, and is kept without them.
    let a = read("https://[::1]:8443/a");
    assert_eq!((a.host.as_str(), a.port), ("::1", 8443));
    assert_eq!(a.to_string(), "https://[::1]:8443/a");
    assert_eq!(read("http://[2001:db8::2]").port, 80);

    for (url, why) in [
        ("example.com:4000", "a URL with a scheme"),
        (
            "quic://example.com:4000",
            "tcp, tls, http or https, not: quic",
        ),
        ("ws://example.com", "tcp, tls, http or https, not: ws"),
        (
            "TCP://example.com:4000",
            "tcp, tls, http or https, not: TCP",
        ),
        ("tcp://example.com", "a tcp or tls address gives its port"),
        ("tls://example.com", "a tcp or tls address gives its port"),
        (
            "tcp://example.com:4000/a",
            "a tcp or tls address has no path",
        ),
        ("tcp://:4000", "an address has a host"),
        ("http://", "an address has a host"),
        ("http://user@example.com/", "no user or password"),
        ("http://user:secret@example.com/", "no user or password"),
        ("http://example.com/a#b", "no fragment"),
        (
            "http://example.com:99999/",
            "a port is a number up to 65535",
        ),
        ("http://example.com:+80/", "a port is a number up to 65535"),
        ("http://example.com:/", "a port is a number up to 65535"),
        (
            "http://example.com:80:80/",
            "a port is a number up to 65535",
        ),
        ("http://[::1/", "an IPv6 address ends with a bracket"),
        (
            "http://[example.com]/",
            "the host in brackets is not an IPv6 address",
        ),
        (
            "http://[::1%eth0]/",
            "the host in brackets is not an IPv6 address",
        ),
        ("http://[::1]80/", "an address has a port after its host"),
        ("http://exa mple.com/", "printable ASCII with no space"),
        (
            "http://example.com/a\r\nX-Injected: 1",
            "printable ASCII with no space",
        ),
        ("http://example.com/\u{e9}", "printable ASCII with no space"),
        ("", "printable ASCII with no space"),
    ] {
        match url.is_empty() {
            true => refused(Address::parse(url), "a URL with a scheme"),
            false => refused(Address::parse(url), why),
        }
    }
}

#[tokio::test]
async fn messages_over_tcp_are_frames_of_a_length_and_the_bytes() {
    let transport = Transport::new();
    let mut receiver = transport.receiver("tcp://127.0.0.1:0").await.unwrap();
    let address = format!("tcp://127.0.0.1:{}", port(&receiver));
    let mut sender = transport.sender(&address).await.unwrap();
    assert_eq!(sender.address().to_string(), address);

    // Many messages on the one connection, each whole and in order.
    let long = vec![0xa5u8; 1_000_000];
    let messages: [&[u8]; 4] = [b"one", b"\x00", &long, b"four"];
    for bytes in messages {
        sender.send(bytes).await.unwrap();
    }
    for bytes in messages {
        let (arrived, path, id) = message(&mut receiver).await;
        assert_eq!(arrived, bytes);
        assert_eq!((path, id), (None, None));
    }
    // A message has bytes, and no more than the greatest frame `tsp_sdk` reads.
    refused(sender.send(b"").await, "a message has bytes");
    refused(
        sender.send(&vec![0; MAX_MESSAGE + 1]).await,
        "longer than is sent",
    );
    sender.send(&vec![7; MAX_MESSAGE]).await.unwrap();
    assert_eq!(message(&mut receiver).await.0.len(), MAX_MESSAGE);
    sender.teardown().await;
    quiet(&mut receiver).await;

    // What the sender writes, read here byte by byte: four bytes of length, most
    // significant first, and the message.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("tcp://{}", listener.local_addr().unwrap());
    let mut sender = transport.sender(&address).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    sender.send(b"hello").await.unwrap();
    sender.send(&[9; 300]).await.unwrap();
    let mut wire = vec![0u8; 4 + 5 + 4 + 300];
    timeout(SOON, peer.read_exact(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&wire[..9], b"\x00\x00\x00\x05hello");
    assert_eq!(&wire[9..13], b"\x00\x00\x01\x2c");
    assert_eq!(&wire[13..], &[9; 300]);

    // The peer closes the connection. The sender sees it before it writes, and the next
    // message goes on a new one.
    drop(peer);
    tokio::time::sleep(Duration::from_millis(100)).await;
    sender.send(b"again").await.unwrap();
    let (mut peer, _) = timeout(SOON, listener.accept()).await.unwrap().unwrap();
    let mut wire = [0u8; 9];
    timeout(SOON, peer.read_exact(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&wire, b"\x00\x00\x00\x05again");
    // With no one listening the send fails, and says so.
    drop((peer, listener));
    tokio::time::sleep(Duration::from_millis(100)).await;
    refused(sender.send(b"lost").await, "no connection");
    refused(
        transport.sender(&address).await.map(|_| ()),
        "no connection",
    );
}

#[tokio::test]
async fn a_receiver_reads_frames_as_tsp_sdk_writes_them_and_reports_each_fault() {
    let transport = Transport::new();
    let mut receiver = transport.receiver("tcp://127.0.0.1:0").await.unwrap();
    let to = receiver.local().unwrap();

    // Two frames in one write, and one frame in three.
    let mut peer = TcpStream::connect(to).await.unwrap();
    peer.write_all(b"\x00\x00\x00\x03abc\x00\x00\x00\x02de")
        .await
        .unwrap();
    assert_eq!(message(&mut receiver).await.0, b"abc");
    assert_eq!(message(&mut receiver).await.0, b"de");
    for part in [&b"\x00\x00"[..], b"\x00\x04wx", b"yz"] {
        peer.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(message(&mut receiver).await.0, b"wxyz");
    // Closed between frames: no fault.
    drop(peer);
    quiet(&mut receiver).await;

    // A frame of no bytes, and one longer than is read: the connection is dropped, and
    // what follows on it is not read.
    let mut peer = TcpStream::connect(to).await.unwrap();
    peer.write_all(b"\x00\x00\x00\x00\x00\x00\x00\x01x")
        .await
        .unwrap();
    assert_eq!(
        dropped(&mut receiver).await,
        "a frame of no bytes is no message"
    );
    quiet(&mut receiver).await;
    let mut peer = TcpStream::connect(to).await.unwrap();
    peer.write_all(b"\x00\x80\x00\x01").await.unwrap();
    assert_eq!(
        dropped(&mut receiver).await,
        "a frame of 8388609 bytes is longer than the 8388608 that are read"
    );
    // The connection was closed on the peer.
    let mut end = [0u8; 1];
    let closed = timeout(SOON, peer.read(&mut end)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));

    // A message cut short, in its length and in its bytes.
    for cut in [&b"\x00\x00"[..], b"\x00\x00\x00\x05he"] {
        let mut peer = TcpStream::connect(to).await.unwrap();
        peer.write_all(cut).await.unwrap();
        drop(peer);
        assert_eq!(
            dropped(&mut receiver).await,
            "the connection ended inside a message"
        );
    }

    // Another connection is served all the while.
    let mut peer = TcpStream::connect(to).await.unwrap();
    peer.write_all(b"\x00\x00\x00\x02ok").await.unwrap();
    assert_eq!(message(&mut receiver).await.0, b"ok");

    // Torn down, the receiver listens no more.
    receiver.teardown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut end = [0u8; 1];
    let after = timeout(SOON, peer.read(&mut end)).await.unwrap();
    assert!(matches!(after, Ok(0) | Err(_)));
    assert!(TcpStream::connect(to).await.is_err());
}

#[tokio::test]
async fn a_receiver_keeps_to_its_limits() {
    let limits = Limits {
        connections: 1,
        idle: Duration::from_millis(300),
        message: Duration::from_millis(300),
        ..LIMITS
    };
    let transport = Transport::new().limits(limits);
    let mut receiver = transport.receiver("tcp://127.0.0.1:0").await.unwrap();
    let to = receiver.local().unwrap();

    // One connection at a time: the second is closed unserved, and reported.
    let mut first = TcpStream::connect(to).await.unwrap();
    first.write_all(b"\x00\x00\x00\x01a").await.unwrap();
    assert_eq!(message(&mut receiver).await.0, b"a");
    let mut second = TcpStream::connect(to).await.unwrap();
    assert!(matches!(
        next(&mut receiver).await,
        Arrival::Event(Event::Full { .. })
    ));
    let mut end = [0u8; 1];
    let closed = timeout(SOON, second.read(&mut end)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));

    // A connection with nothing on it is closed after the idle time, with no fault, and
    // its place is free again.
    let closed = timeout(SOON, first.read(&mut end)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    quiet(&mut receiver).await;

    // A message that is not whole in time is a fault.
    let mut slow = TcpStream::connect(to).await.unwrap();
    slow.write_all(b"\x00\x00\x00\x05he").await.unwrap();
    assert_eq!(
        dropped(&mut receiver).await,
        "a message was not whole in time"
    );
    drop(slow);
}

#[tokio::test]
async fn messages_over_tls_go_only_to_a_certificate_the_sender_trusts() {
    let transport = secure();
    let mut receiver = transport.receiver("tls://127.0.0.1:0").await.unwrap();
    // The name is `localhost`, which the certificate is for.
    let address = format!("tls://localhost:{}", port(&receiver));
    let mut sender = transport.sender(&address).await.unwrap();
    for bytes in [&b"under TLS"[..], &[3; 70_000]] {
        sender.send(bytes).await.unwrap();
        assert_eq!(message(&mut receiver).await.0, bytes);
    }

    // The peer closes: the next message goes on a new connection.
    receiver.teardown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let listening = address.replace("localhost", "127.0.0.1");
    let mut receiver = transport.receiver(&listening).await.unwrap();
    sender.send(b"again").await.unwrap();
    assert_eq!(message(&mut receiver).await.0, b"again");
    sender.teardown().await;

    // A sender that does not trust the certificate sends nothing, and the receiver
    // reports the handshake.
    refused(
        Transport::new().sender(&address).await.map(|_| ()),
        "the TLS handshake failed",
    );
    assert!(dropped(&mut receiver)
        .await
        .starts_with("the TLS handshake failed"));
    // The certificate is for `localhost` and `127.0.0.1`, and not for another address of
    // this machine. Where the machine has no IPv6 loopback there is no such address to try.
    if let Ok(mut other) = transport.receiver("tls://[::1]:0").await {
        let by_other = format!("tls://[::1]:{}", port(&other));
        refused(
            transport.sender(&by_other).await.map(|_| ()),
            "the TLS handshake failed",
        );
        assert!(dropped(&mut other)
            .await
            .starts_with("the TLS handshake failed"));
    }

    // Bytes that are no TLS are a failed handshake too, and nothing of them is a message.
    let mut plain = TcpStream::connect(("127.0.0.1", port(&receiver)))
        .await
        .unwrap();
    plain.write_all(b"\x00\x00\x00\x02no").await.unwrap();
    assert!(dropped(&mut receiver)
        .await
        .starts_with("the TLS handshake failed"));
    quiet(&mut receiver).await;

    // A receiver at a secure address needs a certificate to show.
    for address in ["tls://127.0.0.1:0", "https://127.0.0.1:0"] {
        refused(
            Transport::new().receiver(address).await.map(|_| ()),
            "the transport has none",
        );
    }
}

/// Sends `request` to the receiver as it stands and gives the status line of the answer.
async fn raw(to: std::net::SocketAddr, request: &[u8]) -> String {
    let mut peer = TcpStream::connect(to).await.unwrap();
    peer.write_all(request).await.unwrap();
    let mut answer = Vec::new();
    let _ = timeout(SOON, peer.read_to_end(&mut answer)).await;
    let answer = String::from_utf8_lossy(&answer);
    answer.lines().next().unwrap_or("").to_string()
}

#[tokio::test]
async fn a_message_over_http_is_the_body_of_a_post() {
    for (scheme, transport) in [("http", Transport::new()), ("https", secure())] {
        let listening = format!("{scheme}://127.0.0.1:0");
        let mut receiver = transport.receiver(&listening).await.unwrap();
        let path = "/transport/did:peer:4zQmExample?x=1";
        let address = format!("{scheme}://localhost:{}{path}", port(&receiver));
        let mut sender = transport.sender(&address).await.unwrap();
        for bytes in [&b"posted"[..], &[0xff, 0x00, 0x0a, 0x0d], &[5; 200_000]] {
            sender.send(bytes).await.unwrap();
            let (arrived, at, id) = message(&mut receiver).await;
            assert_eq!(arrived, bytes, "{scheme}");
            assert_eq!((at.as_deref(), id), (Some(path), None));
        }
        refused(sender.send(b"").await, "a message has bytes");
        sender.teardown().await;
        quiet(&mut receiver).await;
    }

    // What is posted, read here byte by byte.
    let transport = Transport::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/in", listener.local_addr().unwrap());
    let mut sender = transport.sender(&address).await.unwrap();
    let served = tokio::spawn(async move {
        let mut seen = Vec::new();
        for status in ["204 No Content", "500 Internal Server Error"] {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let read = peer.read(&mut request).await.unwrap();
            seen.push(String::from_utf8_lossy(&request[..read]).into_owned());
            let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            peer.write_all(answer.as_bytes()).await.unwrap();
        }
        seen
    });
    // Any success status is success, and any other is a failure that names it.
    sender.send(b"body").await.unwrap();
    refused(sender.send(b"body").await, "did not take the message: 500");
    let seen = served.await.unwrap();
    let request = seen[0].to_ascii_lowercase();
    assert!(request.starts_with("post /in http/1.1\r\n"), "{request}");
    assert!(request.contains("\r\ncontent-length: 4\r\n"), "{request}");
    assert!(request.ends_with("\r\n\r\nbody"), "{request}");
}

#[tokio::test]
async fn a_receiver_over_http_takes_a_post_with_a_body_and_nothing_else() {
    let transport = Transport::new();
    let mut receiver = transport.receiver("http://127.0.0.1:0").await.unwrap();
    let to = receiver.local().unwrap();
    let close = "Host: x\r\nConnection: close\r\n";

    let status = raw(to, format!("GET /in HTTP/1.1\r\n{close}\r\n").as_bytes()).await;
    assert_eq!(status, "HTTP/1.1 405 Method Not Allowed");
    assert_eq!(
        dropped(&mut receiver).await,
        "a message is posted, and this request is not a POST"
    );
    let status = raw(
        to,
        format!("POST /in HTTP/1.1\r\n{close}Content-Length: 0\r\n\r\n").as_bytes(),
    )
    .await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert_eq!(
        dropped(&mut receiver).await,
        "a body of no bytes is no message"
    );
    // A body that gives a length over the limit is refused before it is read.
    let status = raw(
        to,
        format!("POST /in HTTP/1.1\r\n{close}Content-Length: 8388609\r\n\r\n").as_bytes(),
    )
    .await;
    assert_eq!(status, "HTTP/1.1 413 Payload Too Large");
    assert_eq!(
        dropped(&mut receiver).await,
        "the body is longer than is read"
    );
    // One in chunks, which gives no length, is refused once it has grown past the limit.
    let mut peer = TcpStream::connect(to).await.unwrap();
    let head = format!("POST /in HTTP/1.1\r\n{close}Transfer-Encoding: chunked\r\n\r\n");
    peer.write_all(head.as_bytes()).await.unwrap();
    let chunk = [
        b"100000\r\n".to_vec(),
        vec![1u8; 0x100000],
        b"\r\n".to_vec(),
    ]
    .concat();
    for _ in 0..9 {
        if peer.write_all(&chunk).await.is_err() {
            break;
        }
    }
    assert_eq!(
        dropped(&mut receiver).await,
        "the body is longer than is read, or it was cut short"
    );
    drop(peer);

    // A good one, by hand, is taken and answered with success.
    let status = raw(
        to,
        format!("POST /a/b HTTP/1.1\r\n{close}Content-Length: 3\r\n\r\nabc").as_bytes(),
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let (bytes, path, _) = message(&mut receiver).await;
    assert_eq!(
        (bytes.as_slice(), path.as_deref()),
        (&b"abc"[..], Some("/a/b"))
    );
    quiet(&mut receiver).await;
}

/// A server of events written here: answers one subscription with `head` and `body`, and
/// gives the request it was sent.
async fn events(
    head: &'static str,
    body: Vec<&'static [u8]>,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!(
        "http://{}/messages/did:peer:4zQmExample",
        listener.local_addr().unwrap()
    );
    let served = tokio::spawn(async move {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let read = peer.read(&mut request).await.unwrap();
        peer.write_all(head.as_bytes()).await.unwrap();
        for part in body {
            peer.write_all(part).await.unwrap();
            peer.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        String::from_utf8_lossy(&request[..read]).into_owned()
    });
    (address, served)
}

const EVENTS: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn a_subscriber_reads_each_event_as_a_message_once() {
    let transport = Transport::new();
    let body: Vec<&'static [u8]> = vec![
        // A comment and a field of no use, then an event: its id and its data.
        b": keep-alive\n\nretry: 1000\nid: 1\ndata: aGVsbG8\n\n",
        // An event in two parts, with carriage returns, and a field with no space.
        b"id:2\r\ndata:",
        b"d29ybGQ\r\n\r\n",
        // One already given, by its id: passed over.
        b"id: 2\ndata: d29ybGQ\n\n",
        b"id: 1\ndata: aGVsbG8\n\n",
        // Data that is not unpadded URL-safe Base64: dropped and reported.
        b"id: 3\ndata: aGVsbG8=\n\n",
        b"id: 3\ndata: not base64\n\n",
        // Data on two lines is joined by a line feed, which is no Base64 either.
        b"id: 3\ndata: aGVs\ndata: bG8\n\n",
        // No data: no event. An id that is no number is no id.
        b"id: 9\n\n",
        b"id: x\ndata: AAEC\n\n",
        // No bytes: no message.
        b"id: 3\ndata:\n\n",
        b"id: 3\ndata: _-8\n\n",
        // The stream ends inside an event, which is not given.
        b"id: 4\ndata: aGVsbG8",
    ];
    let (address, served) = events(EVENTS, body).await;
    let mut receiver = transport.subscribe(&address, None).await.unwrap();
    assert_eq!(receiver.local(), None);
    assert_eq!(
        message(&mut receiver).await,
        (b"hello".to_vec(), None, Some(1))
    );
    assert_eq!(
        message(&mut receiver).await,
        (b"world".to_vec(), None, Some(2))
    );
    let not_base64 = "the data of an event is not unpadded URL-safe Base64";
    for _ in 0..3 {
        assert_eq!(dropped(&mut receiver).await, not_base64);
    }
    assert_eq!(message(&mut receiver).await, (vec![0, 1, 2], None, None));
    assert_eq!(
        dropped(&mut receiver).await,
        "an event of no bytes is no message"
    );
    assert_eq!(
        message(&mut receiver).await,
        (vec![0xff, 0xef], None, Some(3))
    );
    assert_eq!(
        next(&mut receiver).await,
        Arrival::Event(Event::Ended {
            why: "the server closed the stream".into()
        })
    );
    assert_eq!(timeout(SOON, receiver.next()).await.unwrap(), None);
    let request = served.await.unwrap().to_ascii_lowercase();
    assert!(request.starts_with("get /messages/did:peer:4zqmexample http/1.1\r\n"));
    assert!(request.contains("\r\naccept: text/event-stream\r\n"));
    assert!(!request.contains("last-event-id"));

    // Subscribed again after the last id taken: the server is told it, and an event up to
    // it is not given again.
    let body: Vec<&'static [u8]> = vec![b"id: 3\ndata: _-8\n\nid: 4\ndata: aGVsbG8\n\n"];
    let (address, served) = events(EVENTS, body).await;
    let mut receiver = transport.subscribe(&address, Some(3)).await.unwrap();
    assert_eq!(
        message(&mut receiver).await,
        (b"hello".to_vec(), None, Some(4))
    );
    let request = served.await.unwrap().to_ascii_lowercase();
    assert!(request.contains("\r\nlast-event-id: 3\r\n"), "{request}");
}

#[tokio::test]
async fn a_subscription_is_to_a_server_that_answers_with_events() {
    let transport = Transport::new();
    let (address, _served) = events(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        vec![],
    )
    .await;
    refused(
        transport.subscribe(&address, None).await.map(|_| ()),
        "the server gave no events: 404",
    );
    let (address, _served) = events(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n",
        vec![b"data: aGVsbG8\n\n"],
    )
    .await;
    refused(
        transport.subscribe(&address, None).await.map(|_| ()),
        "something other than events: text/html",
    );
    for address in ["tcp://127.0.0.1:9", "tls://127.0.0.1:9"] {
        refused(
            transport.subscribe(address, None).await.map(|_| ()),
            "events are asked for over http or https",
        );
    }
    // A parameter after the type is no fault.
    let (address, _served) = events(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n",
        vec![b"data: aGVsbG8\n\n"],
    )
    .await;
    let mut receiver = transport.subscribe(&address, None).await.unwrap();
    assert_eq!(message(&mut receiver).await.0, b"hello");
}
