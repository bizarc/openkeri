use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use openkeri::http::{Request, Response};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::MAX_BODY;

/// How often a connection that is kept open is given what arrived since.
pub const BEAT: Duration = Duration::from_millis(250);

/// More of an answer, for a connection that is kept open after the first part: what to send
/// each time it is asked, and how long to keep asking.
pub struct Follow {
    pub hold: Duration,
    pub more: Box<dyn FnMut() -> Vec<u8> + Send>,
}

/// What a server hands each request to. It is called on the server's task and does not wait on
/// anything: the state behind it sits in a lock, and what it starts runs on a task of its own.
pub trait Handler: Send + Sync + 'static {
    /// The answer to an HTTP request.
    fn request(&self, request: Request) -> Response;

    /// What goes back on a direct connection for the messages that arrived on it. Nothing,
    /// unless the handler serves streams.
    fn stream(&self, _bytes: &[u8]) -> Vec<u8> {
        Vec::new()
    }

    /// Whether the connection stays open after this answer, and what is sent on it then. A
    /// mailbox query is answered so: with what is held, then with what arrives.
    fn follow(&self, _request: &Request, _first: &Response) -> Option<Follow> {
        None
    }
}

/// Answers HTTP requests on a listener, each through the handler, until the task is dropped.
/// With a TLS configuration the listener speaks HTTPS. A body over [`MAX_BODY`] is refused.
pub async fn serve(
    listener: TcpListener,
    handler: Arc<dyn Handler>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    let acceptor = tls.map(TlsAcceptor::from);
    loop {
        let (stream, _) = listener.accept().await?;
        let (handler, acceptor) = (handler.clone(), acceptor.clone());
        tokio::spawn(async move {
            let service = service_fn(move |incoming| answer(handler.clone(), incoming));
            let http = hyper::server::conn::http1::Builder::new();
            // A connection that fails is the peer's to retry: there is no one here to tell.
            match acceptor {
                Some(acceptor) => {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let _ = http.serve_connection(TokioIo::new(stream), service).await;
                    }
                }
                None => {
                    let _ = http.serve_connection(TokioIo::new(stream), service).await;
                }
            }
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

async fn answer(
    handler: Arc<dyn Handler>,
    incoming: hyper::Request<Incoming>,
) -> Result<hyper::Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let (head, body) = incoming.into_parts();
    let (response, follow) = match Limited::new(body, MAX_BODY).collect().await {
        Ok(body) => {
            let request = Request {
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
                body: body.to_bytes().to_vec(),
            };
            let response = handler.request(request.clone());
            let follow = handler.follow(&request, &response);
            (response, follow)
        }
        Err(_) => (
            Response::refused(413, "the body is larger than this server takes"),
            None,
        ),
    };
    let mut builder = hyper::Response::builder().status(response.status);
    for (name, value) in &response.headers {
        if !name.eq_ignore_ascii_case("Content-Length") {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let body = match follow {
        None => Full::new(Bytes::from(response.body)).boxed(),
        Some(mut follow) => {
            let (parts, feed) = mpsc::channel(16);
            tokio::spawn(async move {
                let until = Instant::now() + follow.hold;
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
                    next = (follow.more)();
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
