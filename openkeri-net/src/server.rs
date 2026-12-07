use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use openkeri::http::{Request, Response};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::MAX_BODY;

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

async fn answer(
    handler: Arc<dyn Handler>,
    incoming: hyper::Request<Incoming>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let (head, body) = incoming.into_parts();
    let response = match Limited::new(body, MAX_BODY).collect().await {
        Ok(body) => handler.request(Request {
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
        }),
        Err(_) => Response::refused(413, "the body is larger than this server takes"),
    };
    let mut builder = hyper::Response::builder().status(response.status);
    for (name, value) in &response.headers {
        if !name.eq_ignore_ascii_case("Content-Length") {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    Ok(builder
        .body(Full::new(Bytes::from(response.body)))
        .unwrap_or_else(|_| {
            let mut failed = hyper::Response::new(Full::new(Bytes::new()));
            *failed.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
            failed
        }))
}
