use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use openkeri::http::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{timeout, Instant};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use zeroize::{Zeroize, Zeroizing};

use crate::limits::{accepted, Watched};
use crate::{Limits, LIMITS, MAX_BODY};

/// How often a connection that is kept open is given what arrived since.
pub const BEAT: Duration = Duration::from_millis(250);

/// More of an answer, for a connection that is kept open after the first part: what to send
/// each time it is asked, and how long to keep asking. An error ends the answer there: the
/// reader has what came before it, and is told why when it asks again.
pub struct Follow {
    pub hold: Duration,
    pub more: Box<dyn FnMut() -> openkeri::Result<Vec<u8>> + Send>,
}

/// What a server hands each request to. It may block, as on the lock its state sits in, or on a
/// key held elsewhere ([`openkeri::keys::Sign`]): the servers call it on the runtime's threads
/// for blocking work, so other connections are served meanwhile. What it starts runs on a task
/// of its own.
pub trait Handler: Send + Sync + 'static {
    /// The answer to an HTTP request.
    fn request(&self, request: Request) -> Response;

    /// What goes back on a direct connection for the messages that arrived on it. Nothing,
    /// unless the handler serves streams.
    fn stream(&self, _bytes: &[u8]) -> Vec<u8> {
        Vec::new()
    }

    /// Told of a request the server refused by itself, with the status it gave: a body it did not
    /// take, or a connection over the count, which is `503` here also where it was closed
    /// unanswered. For a handler that counts what is answered; one that does not ignores it.
    fn refused(&self, _status: u16) {}

    /// Whether the connection stays open after this answer, and what is sent on it then. A
    /// mailbox query is answered so: with what is held, then with what arrives.
    fn follow(&self, _request: &Request, _first: &Response) -> Option<Follow> {
        None
    }
}

/// Answers HTTP requests on a listener, each through the handler, until the task is dropped.
/// With a TLS configuration the listener speaks HTTPS. A body over [`MAX_BODY`] is refused.
/// It keeps to [`LIMITS`], and does not end of itself: a connection it could not take, as when
/// the process has no file descriptor left, is taken once it can be.
pub async fn serve(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    serve_with(listener, handler, tls, LIMITS).await
}

/// The answer to a connection over the limit, sent before it is closed.
const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
Content-Type: application/json\r\n\
Content-Length: 55\r\n\
Retry-After: 1\r\n\
Connection: close\r\n\
\r\n\
{\"description\":\"the server has no connection to spare\"}";

/// How many connections over the limit are told so at once, each for two seconds at most.
const REFUSALS: usize = 64;

/// Tells a connection over the limit so, and closes it. The answer goes after the request's
/// head, or after half a second without one: a client that is sent an answer before it has
/// asked takes it for an error of the connection. What the peer sends after is read, so that
/// closing does not reset the connection, which would lose the answer on its way.
async fn refuse(mut stream: TcpStream) {
    let telling = async {
        let (mut sent, mut buffer) = (Vec::new(), [0u8; 4096]);
        let head = async {
            while !sent.windows(4).any(|w| w == b"\r\n\r\n") && sent.len() < 8192 {
                match stream.read(&mut buffer).await {
                    Ok(n) if n > 0 => sent.extend_from_slice(&buffer[..n]),
                    _ => break,
                }
            }
        };
        let _ = timeout(Duration::from_millis(500), head).await;
        stream.write_all(BUSY).await?;
        stream.shutdown().await?;
        while stream.read(&mut buffer).await? > 0 {}
        Ok::<_, std::io::Error>(())
    };
    let _ = timeout(Duration::from_secs(2), telling).await;
}

/// As [`serve`], with other limits.
pub async fn serve_with(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
) -> std::io::Result<()> {
    let acceptor = tls.map(TlsAcceptor::from);
    let places = Arc::new(Semaphore::new(limits.connections));
    let refusals = Arc::new(Semaphore::new(REFUSALS));
    loop {
        let (stream, place) = accepted(&listener, &places).await;
        let Some(place) = place else {
            handler.refused(503);
            // Every place is taken. Over plain HTTP the peer is told so, while few others are
            // being told; past that, and over HTTPS, the connection is closed unanswered.
            if let (None, Ok(refusing)) = (&acceptor, refusals.clone().try_acquire_owned()) {
                tokio::spawn(async move {
                    refuse(stream).await;
                    drop(refusing);
                });
            }
            continue;
        };
        let (handler, acceptor) = (handler.clone(), acceptor.clone());
        tokio::spawn(async move {
            let stream = Watched::new(stream, limits.send);
            let service = service_fn(move |incoming| answer(handler.clone(), incoming, limits));
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(limits.head);
            // A connection that fails is the peer's to retry: there is no one here to tell.
            match acceptor {
                Some(acceptor) => {
                    let handshake = timeout(limits.head, acceptor.accept(stream)).await;
                    if let Ok(Ok(stream)) = handshake {
                        let _ = http.serve_connection(TokioIo::new(stream), service).await;
                    }
                }
                None => {
                    let _ = http.serve_connection(TokioIo::new(stream), service).await;
                }
            }
            drop(place);
        });
    }
}

/// A body that is sent as its parts arrive, and ends when their sender is dropped.
struct Feed(mpsc::Receiver<Bytes>);

impl Body for Feed {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|part| part.map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// A refusal after which the connection is closed.
fn closing(mut response: Response) -> Response {
    response.headers.push(("Connection".into(), "close".into()));
    response
}

/// Runs what may block on a thread for it, and gives what it gives. A panic there is a panic
/// here, as if it ran here.
pub(crate) async fn apart<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Not run, since the runtime is stopping, and this task with it.
            Err(_) => std::future::pending().await,
        },
    }
}

async fn answer(
    handler: Arc<dyn Handler>,
    incoming: hyper::Request<Incoming>,
    limits: Limits,
) -> Result<hyper::Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let (head, body) = incoming.into_parts();
    // A body that says it is over the limit is refused before any of it is read.
    let over = || {
        closing(Response::refused(
            413,
            "the body is larger than this server takes",
        ))
    };
    let read = match body.size_hint().lower() > MAX_BODY as u64 {
        true => Err(over()),
        false => match timeout(limits.body, Limited::new(body, MAX_BODY).collect()).await {
            Ok(Ok(body)) => Ok(Zeroizing::new(body.to_bytes().to_vec())),
            // The connection is closed after a refusal of its body, which may be partly unread.
            Ok(Err(e)) if e.is::<LengthLimitError>() => Err(over()),
            Ok(Err(_)) => Err(closing(Response::refused(
                400,
                "the body was cut short or is not well formed",
            ))),
            Err(_) => Err(closing(Response::refused(
                408,
                "the body did not arrive in time",
            ))),
        },
    };
    let (response, follow) = match read {
        Ok(mut body) => {
            let mut request = Request {
                method: head.method.as_str().to_string(),
                path: head
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_else(|| "/".into()),
                headers: head
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_string(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect(),
                body: std::mem::take(&mut *body),
            };
            apart(move || {
                let response = handler.request(request.clone());
                let follow = handler.follow(&request, &response);
                // It may carry a controller's secret for witness codes.
                request.body.zeroize();
                (response, follow)
            })
            .await
        }
        Err(refusal) => {
            handler.refused(refusal.status);
            (refusal, None)
        }
    };
    let mut builder = hyper::Response::builder().status(response.status);
    for (name, value) in &response.headers {
        if !name.eq_ignore_ascii_case("Content-Length") {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let body = match follow {
        None => Full::new(Bytes::from(response.body)).boxed(),
        Some(Follow { hold, mut more }) => {
            let (parts, feed) = mpsc::channel(16);
            tokio::spawn(async move {
                let until = Instant::now() + hold;
                let mut next = response.body;
                loop {
                    // A reader that went away ends the answer.
                    if !next.is_empty() && parts.send(Bytes::from(next)).await.is_err() {
                        return;
                    }
                    if Instant::now() >= until || parts.is_closed() {
                        return;
                    }
                    tokio::time::sleep(BEAT).await;
                    let came;
                    (came, more) = apart(move || (more(), more)).await;
                    next = match came {
                        Ok(came) => came,
                        Err(_) => return,
                    };
                }
            });
            Feed(feed).boxed()
        }
    };
    Ok(builder.body(body).unwrap_or_else(|_| {
        let mut failed = hyper::Response::new(Full::new(Bytes::new()).boxed());
        *failed.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
        failed
    }))
}
