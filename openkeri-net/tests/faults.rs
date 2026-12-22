//! Test plan 5.4: the servers and the client under network faults. Slow peers, requests and
//! answers cut short, connections dropped, and bodies too large, sent over raw sockets or
//! through a small proxy that injects the fault. Each test has a hard time limit, and the
//! servers run with short limits so that the whole file takes seconds.
//!
//! What is measured is printed: run with `--nocapture` to see it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openkeri::event::{incept, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::keys::{key_digest, Signer};
use openkeri_net::{serve, serve_with, tcp, Client, Follow, Handler, Limits, LIMITS, MAX_BODY};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Limits short enough to be reached in a test.
const SHORT: Limits = Limits {
    connections: 64,
    head: Duration::from_millis(500),
    body: Duration::from_millis(500),
    send: Duration::from_millis(500),
    idle: Duration::from_secs(1),
};

/// The most any one step of a test may take: a hang fails the test instead of stopping it.
const HARD: Duration = Duration::from_secs(20);

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(HARD, future).await.expect("no hang")
}

fn tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// The file descriptors the process has open: the whole process, so other tests count too.
fn descriptors() -> usize {
    std::fs::read_dir("/dev/fd").map_or(0, |d| d.count())
}

/// Waits until the runtime's live tasks come back to `count`, and gives how long that took.
/// A connection the server has not taken yet has no task: a test first makes sure that it has
/// been taken, or this returns at once and shows nothing.
async fn settles(count: usize, most: Duration) -> Duration {
    let started = Instant::now();
    while tasks() > count {
        assert!(
            started.elapsed() < most,
            "{} tasks still alive after {most:?}, against {count}",
            tasks()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    started.elapsed()
}

/// Answers every request with a body of a set size, and every stream with one too; with a
/// size of 0, a stream with what it was given.
struct Sized {
    size: usize,
    asked: AtomicUsize,
}

impl Sized {
    fn new(size: usize) -> Arc<Self> {
        Arc::new(Self {
            size,
            asked: AtomicUsize::new(0),
        })
    }

    /// Waits until the handler has been asked: the connection that asked has been taken.
    async fn is_asked(&self) {
        while self.asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

impl Handler for Sized {
    fn request(&self, _: Request) -> Response {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut response = Response::status(200);
        response.body = vec![b'y'; self.size];
        response
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match self.size {
            0 => bytes.to_vec(),
            size => vec![b'y'; size],
        }
    }
}

async fn http_server(handler: Arc<dyn Handler>, limits: Limits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve_with(listener, handler, None, limits));
    address
}

async fn tcp_server(handler: Arc<dyn Handler>, limits: Limits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(tcp::serve_with(listener, handler, limits));
    address
}

/// What comes back on a connection until it closes, fails, or `wait` is up, and how it ended.
async fn read_all(connection: &mut TcpStream, wait: Duration) -> (Vec<u8>, &'static str) {
    let mut back = Vec::new();
    let mut buffer = vec![0u8; 65536];
    let until = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(until, connection.read(&mut buffer)).await {
            Ok(Ok(0)) => return (back, "closed"),
            Ok(Ok(n)) => back.extend_from_slice(&buffer[..n]),
            Ok(Err(_)) => return (back, "reset"),
            Err(_) => return (back, "open"),
        }
    }
}

fn status_of(answer: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(answer);
    text.strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn body_of(answer: &[u8]) -> String {
    let text = String::from_utf8_lossy(answer);
    text.split_once("\r\n\r\n")
        .map_or(String::new(), |(_, body)| body.to_string())
}

/// A signed inception: a whole CESR message.
fn message() -> Vec<u8> {
    let signer = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let event = incept(&Inception::single(
        &signer.public_key(),
        &key_digest(&next.public_key()),
    ))
    .unwrap();
    let signature = signer.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature]).encode_bytes().unwrap()
}

// ---- a proxy that injects faults into what a server sends back ----

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Passes this many bytes of the answer, then closes the connection.
    Cut(usize),
    /// Passes this many bytes of the answer, then resets the connection.
    Reset(usize),
    /// Passes the answer a byte at a time, with this pause between bytes.
    Trickle(Duration),
    /// Passes the request on and nothing of the answer back.
    Silent,
}

/// A proxy in front of `target`: requests pass through as they are, answers with `fault`.
async fn proxy(target: SocketAddr, fault: Fault) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let server = TcpStream::connect(target).await.unwrap();
                if let Fault::Reset(_) = fault {
                    // Closed with this set, the connection is reset rather than ended.
                    client.set_zero_linger().unwrap();
                }
                let (mut client_in, mut client_out) = client.into_split();
                let (mut server_in, mut server_out) = server.into_split();
                let upstream = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut client_in, &mut server_out).await;
                    client_in
                });
                let mut buffer = vec![0u8; 65536];
                let mut passed = 0;
                loop {
                    let n = match server_in.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    match fault {
                        Fault::Cut(most) | Fault::Reset(most) => {
                            let take = n.min(most - passed);
                            if client_out.write_all(&buffer[..take]).await.is_err() {
                                break;
                            }
                            passed += take;
                            if passed == most {
                                break;
                            }
                        }
                        Fault::Trickle(pause) => {
                            for byte in &buffer[..n] {
                                if client_out.write_all(&[*byte]).await.is_err() {
                                    return;
                                }
                                tokio::time::sleep(pause).await;
                            }
                        }
                        Fault::Silent => {}
                    }
                }
                // Both halves of the client's side go, which closes or resets it.
                upstream.abort();
                let _ = upstream.await;
                drop(client_out);
            });
        }
    });
    address
}

// ---- the HTTP server: slow clients ----

#[tokio::test(flavor = "multi_thread")]
async fn slow_heads_are_closed_in_time_and_other_clients_are_served_meanwhile() {
    within(async {
        let handler = Sized::new(2);
        let limits = Limits {
            connections: 256,
            ..SHORT
        };
        let address = http_server(handler.clone(), limits).await;
        let base = tasks();
        let fds = descriptors();

        // A hundred clients send a head a byte at a time, every 100 milliseconds, never
        // finishing it.
        let slow = 100;
        let mut drips = Vec::new();
        for _ in 0..slow {
            let mut connection = TcpStream::connect(address).await.unwrap();
            drips.push(tokio::spawn(async move {
                let started = Instant::now();
                connection.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                let mut buffer = [0u8; 64];
                loop {
                    if connection.write_all(b"X").await.is_err() {
                        return started.elapsed();
                    }
                    match timeout(Duration::from_millis(100), connection.read(&mut buffer)).await {
                        Ok(Ok(0)) | Ok(Err(_)) => return started.elapsed(),
                        Ok(Ok(_)) => panic!("a head never finished is not answered"),
                        Err(_) => {}
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The test's own tasks of the slow clients aside.
        let busy = (tasks() - base - slow, descriptors().saturating_sub(fds));

        // Meanwhile another client is answered at once.
        let started = Instant::now();
        let client = Client::new().timeout(Duration::from_secs(5));
        let answer = client.fetch(&format!("http://{address}/")).await.unwrap();
        let served_in = started.elapsed();
        assert_eq!(answer.status, 200);
        assert!(served_in < Duration::from_millis(500), "{served_in:?}");

        // Each slow client is closed once the time for a head is up, and nothing of it stays.
        let mut longest = Duration::ZERO;
        for drip in drips {
            longest = longest.max(drip.await.unwrap());
        }
        assert!(longest >= SHORT.head, "{longest:?}");
        assert!(longest < SHORT.head * 3, "{longest:?}");
        let settled = settles(base, Duration::from_secs(2)).await;
        println!(
            "{slow} slow heads: {} server tasks and about {} descriptors (both ends) while open; another \
             client served in {served_in:?}; every slow head closed within {longest:?}; tasks \
             back to {base} {settled:?} later",
            busy.0, busy.1
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_connection_with_no_request_on_it_is_closed_in_time() {
    within(async {
        let address = http_server(Sized::new(2), SHORT).await;
        // Nothing sent at all.
        let mut silent = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        let (back, how) = read_all(&mut silent, Duration::from_secs(5)).await;
        assert_eq!((back.len(), how), (0, "closed"));
        let took = started.elapsed();
        assert!(took >= SHORT.head && took < SHORT.head * 3, "{took:?}");

        // A connection kept open after an answer: closed once it sends no next head in time.
        let mut kept = TcpStream::connect(address).await.unwrap();
        kept.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let started = Instant::now();
        let (back, how) = read_all(&mut kept, Duration::from_secs(5)).await;
        assert_eq!(status_of(&back), 200);
        assert_eq!(how, "closed");
        let took = started.elapsed();
        assert!(took >= SHORT.head && took < SHORT.head * 3, "{took:?}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_stops_or_trickles_is_answered_408_in_time() {
    within(async {
        let handler = Sized::new(2);
        let address = http_server(handler.clone(), SHORT).await;

        // Ten bytes said, three sent, then silence.
        let mut stopped = TcpStream::connect(address).await.unwrap();
        stopped
            .write_all(b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
        let started = Instant::now();
        let (back, how) = read_all(&mut stopped, Duration::from_secs(5)).await;
        let took = started.elapsed();
        assert_eq!(status_of(&back), 408, "{}", String::from_utf8_lossy(&back));
        assert!(body_of(&back).contains("did not arrive in time"));
        assert_eq!(how, "closed");
        assert!(took >= SHORT.body && took < SHORT.body * 3, "{took:?}");

        // A hundred bytes said, sent a byte every 50 milliseconds: each byte comes in time,
        // the body does not.
        let mut trickle = TcpStream::connect(address).await.unwrap();
        trickle
            .write_all(b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        let (mut reading, mut writing) = trickle.into_split();
        let drip = tokio::spawn(async move {
            for _ in 0..100 {
                if writing.write_all(b"x").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let started = Instant::now();
        let mut back = Vec::new();
        let _ = timeout(Duration::from_secs(5), reading.read_to_end(&mut back)).await;
        let took = started.elapsed();
        assert_eq!(status_of(&back), 408);
        assert!(took < SHORT.body * 3, "{took:?}");
        drip.abort();
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    })
    .await;
}

// ---- the HTTP server: bodies and heads too large, and requests cut short ----

#[tokio::test(flavor = "multi_thread")]
async fn a_body_said_to_be_over_the_limit_is_refused_before_any_of_it_is_read() {
    within(async {
        // The server's own limits: the refusal does not wait for a timer.
        let handler = Sized::new(2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, handler.clone(), None));
        for length in [MAX_BODY as u64 + 1, 1 << 40] {
            let mut connection = TcpStream::connect(address).await.unwrap();
            let head = format!("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n");
            connection.write_all(head.as_bytes()).await.unwrap();
            let started = Instant::now();
            let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
            let took = started.elapsed();
            assert_eq!(status_of(&back), 413, "{length}");
            assert!(body_of(&back).contains("larger than this server takes"));
            assert_eq!(how, "closed");
            assert!(took < Duration::from_millis(500), "{length}: {took:?}");
        }
        // At the limit it is waited for.
        let mut connection = TcpStream::connect(address).await.unwrap();
        let head = format!("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: {MAX_BODY}\r\n\r\n");
        connection.write_all(head.as_bytes()).await.unwrap();
        let (back, how) = read_all(&mut connection, Duration::from_millis(500)).await;
        assert_eq!((back.len(), how), (0, "open"));
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_cut_short_or_malformed_is_refused_as_such() {
    within(async {
        let handler = Sized::new(2);
        let address = http_server(handler.clone(), SHORT).await;
        let cases: [(&str, &[u8]); 3] = [
            (
                "a chunk whose size is not a number",
                b"PUT / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc",
            ),
            (
                "a chunk cut short, then the sending side closed",
                b"PUT / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc",
            ),
            (
                "a body shorter than its length, then the sending side closed",
                b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            ),
        ];
        for (case, request) in cases {
            let mut connection = TcpStream::connect(address).await.unwrap();
            connection.write_all(request).await.unwrap();
            connection.shutdown().await.unwrap();
            let (back, _) = read_all(&mut connection, Duration::from_secs(5)).await;
            assert_eq!(
                status_of(&back),
                400,
                "{case}: {}",
                String::from_utf8_lossy(&back)
            );
            assert!(
                body_of(&back).contains("cut short or is not well formed"),
                "{case}"
            );
        }
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn heads_too_large_or_with_too_many_fields_are_refused_431() {
    within(async {
        let handler = Sized::new(2);
        let address = http_server(handler.clone(), SHORT).await;
        let mut long = b"GET / HTTP/1.1\r\nHost: x\r\nX-Long: ".to_vec();
        long.extend(vec![b'a'; 1 << 20]);
        let mut many = b"GET / HTTP/1.1\r\nHost: x\r\n".to_vec();
        for n in 0..200 {
            many.extend(format!("X-{n}: v\r\n").bytes());
        }
        many.extend(b"\r\n");
        for (case, request) in [("a field of a mebibyte", long), ("200 fields", many)] {
            let mut connection = TcpStream::connect(address).await.unwrap();
            // The server may stop reading before all of it is sent.
            let _ = connection.write_all(&request).await;
            let started = Instant::now();
            let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
            assert_eq!(status_of(&back), 431, "{case}");
            assert_ne!(how, "open", "{case}");
            assert!(started.elapsed() < Duration::from_millis(500), "{case}");
        }
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    })
    .await;
}

// ---- the HTTP server: connections dropped, and the count of connections ----

#[tokio::test(flavor = "multi_thread")]
async fn clients_that_drop_mid_request_or_mid_answer_leave_nothing_behind() {
    within(async {
        let handler = Sized::new(4 << 20);
        let address = http_server(handler.clone(), SHORT).await;
        let base = tasks();
        for n in 0..50 {
            let mut connection = TcpStream::connect(address).await.unwrap();
            let request: &[u8] = match n % 3 {
                0 => b"GET / HTTP/1.1\r\nHo",
                1 => b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc",
                // A whole request, its answer of four mebibytes left unread.
                _ => b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            };
            connection.write_all(request).await.unwrap();
            if n % 3 == 2 {
                let mut some = [0u8; 1024];
                connection.read_exact(&mut some).await.unwrap();
            }
            drop(connection);
        }
        // The server still serves, and connections are taken in order: once this one is
        // answered, every one before it has been taken.
        let mut connection = TcpStream::connect(address).await.unwrap();
        connection
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
        assert_eq!((status_of(&back), how), (200, "closed"));
        assert_eq!(body_of(&back).len(), 4 << 20);
        let settled = settles(base, Duration::from_secs(2)).await;
        println!(
            "50 clients dropped mid-request or mid-answer: tasks back to {base} in {settled:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_takes_nothing_of_an_answer_is_closed_after_the_send_limit() {
    within(async {
        // An answer far larger than the connection's buffers.
        let size = 12 << 20;
        let handler = Sized::new(size);
        let address = http_server(handler.clone(), SHORT).await;
        let base = tasks();
        let started = Instant::now();
        let mut connection = TcpStream::connect(address).await.unwrap();
        connection
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // It reads nothing; the server gives up on it. Timed from before the request, so that
        // the server's own time for the answer lies within what is measured.
        handler.is_asked().await;
        settles(base, SHORT.send * 4).await;
        let settled = started.elapsed();
        assert!(settled >= SHORT.send, "{settled:?}");
        // What the buffers held is there, then the end: never the whole answer.
        let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
        assert!(back.len() < size, "{}", back.len());
        assert_ne!(how, "open");
        println!(
            "a reader that took nothing: closed {settled:?} after its request, with {} bytes \
             of {size} in the buffers",
            back.len()
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_over_the_count_are_told_503_and_the_rest_are_served() {
    within(async {
        let limits = Limits {
            connections: 8,
            head: Duration::from_secs(10),
            ..SHORT
        };
        let handler = Sized::new(2);
        let address = http_server(handler.clone(), limits).await;
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        // One more is told why after its head, and closed, at once.
        let mut extra = TcpStream::connect(address).await.unwrap();
        extra
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let started = Instant::now();
        let (back, how) = read_all(&mut extra, Duration::from_secs(5)).await;
        assert_eq!(status_of(&back), 503, "{}", String::from_utf8_lossy(&back));
        assert_eq!(how, "closed");
        assert!(started.elapsed() < Duration::from_millis(500));
        // The client gives the server's reason.
        let client = Client::new().timeout(Duration::from_secs(5));
        let busy = client.fetch(&format!("http://{address}/")).await.unwrap();
        assert_eq!(busy.status, 503);
        assert_eq!(busy.reason(), "the server has no connection to spare");
        assert_eq!(busy.header("Retry-After"), Some("1"));
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);

        // Once the others close, the places are free again.
        drop(held);
        let mut answer = client.fetch(&format!("http://{address}/")).await.unwrap();
        for _ in 0..50 {
            if answer.status == 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            answer = client.fetch(&format!("http://{address}/")).await.unwrap();
        }
        assert_eq!(answer.status, 200);
    })
    .await;
}

// ---- the HTTP client against servers that fail ----

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_cut_short_is_an_error_and_never_taken_as_whole() {
    within(async {
        let size = 100_000;
        let server = http_server(Sized::new(size), LIMITS).await;
        let client = Client::new().timeout(Duration::from_secs(5));
        for fault in [Fault::Cut(50_000), Fault::Reset(50_000), Fault::Cut(20)] {
            let address = proxy(server, fault).await;
            let started = Instant::now();
            let failed = client
                .fetch(&format!("http://{address}/"))
                .await
                .unwrap_err();
            assert!(
                failed.0.starts_with("the answer's body could not be read")
                    || failed.0.starts_with("the request failed"),
                "{fault:?}: {failed}"
            );
            assert!(started.elapsed() < Duration::from_secs(1), "{fault:?}");
        }
        // Whole, through the same kind of proxy, it is taken.
        let address = proxy(server, Fault::Cut(usize::MAX)).await;
        let whole = client.fetch(&format!("http://{address}/")).await.unwrap();
        assert_eq!(whole.body.len(), size);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_never_answers_or_trickles_fails_within_the_clients_time() {
    within(async {
        let server = http_server(Sized::new(10_000), LIMITS).await;
        let client = Client::new().timeout(Duration::from_secs(1));
        let faults = [Fault::Silent, Fault::Trickle(Duration::from_millis(20))];
        for fault in faults {
            let address = proxy(server, fault).await;
            let started = Instant::now();
            let failed = client
                .fetch(&format!("http://{address}/"))
                .await
                .unwrap_err();
            let took = started.elapsed();
            assert!(
                failed.0.starts_with("no answer in time"),
                "{fault:?}: {failed}"
            );
            assert!(took >= Duration::from_secs(1), "{fault:?}: {took:?}");
            assert!(took < Duration::from_millis(1500), "{fault:?}: {took:?}");
        }
        // A server that never accepts what it is sent: the same.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let started = Instant::now();
        let failed = client
            .send(
                &format!("http://{address}/"),
                &http::put(&vec![b'x'; 8 << 20], "/"),
            )
            .await
            .unwrap_err();
        assert!(failed.0.starts_with("no answer in time"), "{failed}");
        assert!(started.elapsed() < Duration::from_millis(1500));
        drop(listener);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_said_to_be_over_the_limit_is_refused_before_any_of_it_is_read() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut connection, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut asked = [0u8; 1024];
                    let _ = connection.read(&mut asked).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nyyyy",
                        1u64 << 40
                    );
                    let _ = connection.write_all(head.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        let client = Client::new().timeout(Duration::from_secs(10));
        let started = Instant::now();
        let failed = client
            .fetch(&format!("http://{address}/"))
            .await
            .unwrap_err();
        assert_eq!(
            failed.0,
            "the answer's body is larger than is read: 16777216"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    })
    .await;
}

// ---- the TCP client: `tcp::exchange` ----

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_with_a_server_that_takes_nothing_ends_in_time() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let keep = tokio::spawn(async move {
            let (connection, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(connection);
        });
        let wait = Duration::from_secs(1);
        let started = Instant::now();
        let failed = tcp::exchange(&url, &vec![b'x'; MAX_BODY], wait)
            .await
            .unwrap_err();
        let took = started.elapsed();
        assert!(
            failed.0.starts_with("the stream could not be sent"),
            "{failed}"
        );
        assert!(
            took < wait + tcp::QUIET * 3 + Duration::from_millis(300),
            "{took:?}"
        );
        keep.abort();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_with_a_server_that_never_answers_is_an_empty_answer_in_time() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let wait = Duration::from_millis(500);
        let started = Instant::now();
        let back = tcp::exchange(&url, b"ask", wait).await.unwrap();
        let took = started.elapsed();
        assert!(back.is_empty());
        assert!(
            took >= wait && took < wait + Duration::from_millis(300),
            "{took:?}"
        );
        drop(listener);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_with_a_server_that_trickles_is_an_error_in_time() {
    within(async {
        // A byte every 200 milliseconds: never three quiet spells, never whole.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            for _ in 0..500 {
                if connection.write_all(b"-").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        let wait = Duration::from_secs(1);
        let started = Instant::now();
        let failed = tcp::exchange(&url, b"ask", wait).await.unwrap_err();
        let took = started.elapsed();
        assert!(
            failed.0.starts_with("the answer did not end in time"),
            "{failed}"
        );
        assert!(
            took < wait + tcp::QUIET * 3 + Duration::from_millis(300),
            "{took:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_whose_connection_fails_in_the_middle_of_a_message_is_an_error() {
    within(async {
        let whole = message();
        let half = whole[..whole.len() / 2].to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut asked = [0u8; 3];
            connection.read_exact(&mut asked).await.unwrap();
            connection.write_all(&half).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Reset, not closed.
            connection.set_zero_linger().unwrap();
            drop(connection);
        });
        let failed = tcp::exchange(&url, b"ask", Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(
            failed
                .0
                .starts_with("the connection failed in the middle of the answer"),
            "{failed}"
        );
    })
    .await;
}

// ---- the TCP server ----

#[tokio::test(flavor = "multi_thread")]
async fn a_message_sent_a_byte_at_a_time_is_not_waited_for_and_others_are_served() {
    within(async {
        let address = tcp_server(Sized::new(0), SHORT).await;
        let url = format!("tcp://{address}");
        let base = tasks();
        let whole = message();

        // Fifty clients send a message a byte every 50 milliseconds: never idle, never whole.
        let mut drips = Vec::new();
        for _ in 0..50 {
            let (mut reading, mut writing) =
                TcpStream::connect(address).await.unwrap().into_split();
            let bytes = whole.clone();
            let writer = tokio::spawn(async move {
                for byte in bytes {
                    if writing.write_all(&[byte]).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
            drips.push(tokio::spawn(async move {
                let started = Instant::now();
                let mut back = Vec::new();
                let _ = reading.read_to_end(&mut back).await;
                writer.abort();
                (started.elapsed(), back)
            }));
        }
        // Another client is answered meanwhile.
        let started = Instant::now();
        let back = tcp::exchange(&url, &whole, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(back, whole);
        let served_in = started.elapsed();
        let mut longest = Duration::ZERO;
        for drip in drips {
            let (took, back) = drip.await.unwrap();
            assert!(back.is_empty(), "a message never whole is not handed on");
            longest = longest.max(took);
        }
        assert!(longest >= SHORT.body, "{longest:?}");
        assert!(longest < SHORT.body * 3, "{longest:?}");
        let settled = settles(base, Duration::from_secs(2)).await;
        println!(
            "50 slow streams: another client answered in {served_in:?}; every slow stream \
             closed within {longest:?}; tasks back {settled:?} later"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_cut_in_the_middle_of_a_message_is_answered_for_what_it_held() {
    within(async {
        // The handler is given what came, and the closing peer is answered: a witness or a
        // watcher takes nothing from a message cut short.
        let address = tcp_server(Sized::new(0), SHORT).await;
        let whole = message();
        let mut connection = TcpStream::connect(address).await.unwrap();
        connection.write_all(&whole[..40]).await.unwrap();
        connection.shutdown().await.unwrap();
        let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
        assert_eq!((back, how), (whole[..40].to_vec(), "closed"));
        // And one dropped without a word costs nothing.
        let base = tasks();
        for _ in 0..20 {
            let mut connection = TcpStream::connect(address).await.unwrap();
            connection.write_all(&whole[..40]).await.unwrap();
            connection.set_zero_linger().unwrap();
            drop(connection);
        }
        // Connections are taken in order: once this one is answered, every one before it has
        // been taken.
        let mut connection = TcpStream::connect(address).await.unwrap();
        connection.write_all(&whole).await.unwrap();
        connection.shutdown().await.unwrap();
        let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
        assert_eq!((back, how), (whole, "closed"));
        settles(base, Duration::from_secs(2)).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_reader_that_takes_nothing_of_an_answer_is_closed_after_the_send_limit() {
    within(async {
        let size = 12 << 20;
        let handler = Sized::new(size);
        let address = tcp_server(handler.clone(), SHORT).await;
        let base = tasks();
        // Timed from before the stream is sent, as in the test of the HTTP server.
        let started = Instant::now();
        let mut connection = TcpStream::connect(address).await.unwrap();
        connection.write_all(b"abc").await.unwrap();
        // Its sending side closed: the server answers for what it held, and is not read.
        connection.shutdown().await.unwrap();
        handler.is_asked().await;
        settles(base, SHORT.send * 4).await;
        let settled = started.elapsed();
        assert!(settled >= SHORT.send, "{settled:?}");
        let (back, how) = read_all(&mut connection, Duration::from_secs(5)).await;
        assert!(back.len() < size);
        assert_ne!(how, "open");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_connections_over_the_count_are_closed_at_once() {
    within(async {
        let limits = Limits {
            connections: 4,
            ..SHORT
        };
        let address = tcp_server(Sized::new(0), limits).await;
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut extra = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        let (back, how) = read_all(&mut extra, Duration::from_secs(5)).await;
        assert_eq!((back.len(), how), (0, "closed"));
        assert!(started.elapsed() < Duration::from_millis(300));
        drop(held);
        // The places come free, and a stream is answered.
        let url = format!("tcp://{address}");
        let whole = message();
        let mut back = Vec::new();
        for _ in 0..50 {
            back = tcp::exchange(&url, &whole, Duration::from_millis(500))
                .await
                .unwrap_or_default();
            if !back.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(back, whole);
    })
    .await;
}

#[test]
fn the_limits_unless_others_are_given() {
    assert_eq!(
        LIMITS,
        Limits {
            connections: 1024,
            head: Duration::from_secs(30),
            body: Duration::from_secs(60),
            send: Duration::from_secs(30),
            idle: tcp::IDLE,
        }
    );
    assert_eq!(Limits::default(), LIMITS);
    assert_eq!(tcp::SEND, Duration::from_secs(30));
}

/// Answers with a first part, then keeps the connection open for its hold and sends what
/// `more` gives each beat.
struct Held {
    hold: Duration,
    every: Option<usize>,
}

impl Handler for Held {
    fn request(&self, _: Request) -> Response {
        let mut response = Response::status(200);
        response.body = b"first".to_vec();
        response
    }

    fn follow(&self, _: &Request, _: &Response) -> Option<Follow> {
        let (every, mut beat) = (self.every, 0);
        Some(Follow {
            hold: self.hold,
            more: Box::new(move || {
                beat += 1;
                Ok(match every {
                    Some(every) if beat % every == 0 => b"-more".to_vec(),
                    _ => Vec::new(),
                })
            }),
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_held_open_is_not_cut_by_the_time_for_a_head_or_a_write() {
    within(async {
        // A hold three times the time for a head, and for a write: with parts on the way, and
        // with none.
        let hold = Duration::from_millis(1500);
        let client = Client::new().timeout(Duration::from_secs(5));
        for (every, want) in [(Some(2), 3), (None, 0)] {
            let address = http_server(Arc::new(Held { hold, every }), SHORT).await;
            let started = Instant::now();
            let answer = client
                .send(&format!("http://{address}/"), &Request::get("/"))
                .await
                .unwrap();
            let took = started.elapsed();
            assert!(answer.body.starts_with(b"first"));
            let parts = answer.body.windows(5).filter(|w| *w == b"-more").count();
            assert!(parts + 1 >= want && parts <= want, "{every:?}: {parts}");
            assert!(
                took >= hold && took < hold + SHORT.head,
                "{every:?}: {took:?}"
            );
        }
    })
    .await;
}
