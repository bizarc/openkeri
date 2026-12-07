use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{Event, Message};
use openkeri::http::{self, Introduced, Request, Response, Url};
use openkeri::kel::Log;
use openkeri::notice::Notice;
use openkeri::witness::{Answer, Promulgation, Visit};
use openkeri::Result;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::{failed, tcp, MAX_BODY};

/// The introductions followed from one: an answer that is itself introductions is followed,
/// this many times at most.
const HOPS: usize = 4;

/// The asking side: it opens a connection for each request and closes it after the answer.
#[derive(Clone)]
pub struct Client {
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client that trusts the certificate authorities Mozilla's root program trusts, and
    /// gives each request thirty seconds.
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(roots)
    }

    /// A client that trusts these roots and no others for HTTPS.
    pub fn with_roots(roots: RootCertStore) -> Self {
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: Arc::new(tls),
            timeout: Duration::from_secs(30),
        }
    }

    /// The same client with another limit on the time one request may take.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends a request to an endpoint and gives its answer. The request's path is a route under
    /// the endpoint's URL, so an endpoint may sit under a path of its host.
    pub async fn send(&self, url: &str, request: &Request) -> Result<Response> {
        let url = Url::parse(url)?;
        let mut request = request.clone();
        request.path = url.at(&request.path);
        self.exchange(&url, request).await
    }

    /// The answer to a `GET` of a URL as it stands.
    pub async fn fetch(&self, url: &str) -> Result<Response> {
        let url = Url::parse(url)?;
        let request = Request::get(&url.path);
        self.exchange(&url, request).await
    }

    async fn exchange(&self, url: &Url, request: Request) -> Result<Response> {
        let work = async {
            let Ok(tcp) = TcpStream::connect((url.host.as_str(), url.port)).await else {
                return failed("no connection", format!("{}:{}", url.host, url.port));
            };
            match url.scheme.as_str() {
                "http" => over(TokioIo::new(tcp), url, request).await,
                "https" => {
                    let Ok(name) = ServerName::try_from(url.host.clone()) else {
                        return failed("not a host name", &url.host);
                    };
                    let connector = TlsConnector::from(self.tls.clone());
                    match connector.connect(name, tcp).await {
                        Ok(tls) => over(TokioIo::new(tls), url, request).await,
                        Err(e) => failed("the TLS handshake failed", e),
                    }
                }
                other => failed("requests go over http or https, not", other),
            }
        };
        match tokio::time::timeout(self.timeout, work).await {
            Ok(answer) => answer,
            Err(_) => failed("no answer in time from", &url.host),
        }
    }

    /// Posts one message to an endpoint's `/`.
    pub async fn post(
        &self,
        url: &str,
        message: &Message,
        destination: Option<&str>,
    ) -> Result<Response> {
        self.send(url, &http::post(message, destination, "/")?)
            .await
    }

    /// Sends a whole stream to an endpoint's `/` in one request. This is how a controller hands
    /// a log with its receipts to a watcher, or to anyone who should hold a copy.
    pub async fn publish(&self, url: &str, stream: &[u8]) -> Result<()> {
        let response = self.send(url, &http::put(stream, "/")).await?;
        match response.status {
            200..=299 => Ok(()),
            status => failed(
                "the stream was refused",
                format!("{status} {}", response.reason()),
            ),
        }
    }

    /// Fetches an introduction and takes in what comes back, verified: logs by `log`, signed
    /// replies by `endpoints`. An answer that introduces further is followed.
    pub async fn introduce(
        &self,
        oobi: &Oobi,
        log: &mut Log,
        endpoints: &mut Endpoints,
    ) -> Result<Introduced> {
        let mut due = vec![oobi.clone()];
        let mut last = Introduced::Endpoints(vec![]);
        for _ in 0..HOPS {
            let mut next = Vec::new();
            for oobi in &due {
                let response = self.fetch(&oobi.url).await?;
                match http::introduced(oobi, &response, log, endpoints)? {
                    Introduced::More(more) => next.extend(more),
                    other => last = other,
                }
            }
            if next.is_empty() {
                // What the first introduction names, with everything that was followed in.
                return Ok(match last {
                    Introduced::Endpoints(_) if !oobi.is_blind() => {
                        Introduced::Endpoints(oobi.proven(endpoints, log))
                    }
                    other => other,
                });
            }
            due = next;
        }
        failed(
            "the introduction leads to more introductions than are followed",
            HOPS,
        )
    }

    /// The URL to reach an endpoint provider at: the one its signed reply gives for `https`,
    /// `http` or `tcp`, in that order.
    pub fn place(endpoints: &Endpoints, eid: &str) -> Option<String> {
        let locations = endpoints.locations(eid);
        ["https", "http", "tcp"]
            .iter()
            .find_map(|scheme| locations.iter().find(|l| l.scheme == *scheme))
            .map(|location| location.url.clone())
    }

    /// Makes one visit of a round-robin or of a witness's gossip, to the witness's URL
    /// ([`Client::place`]). A witness with no URL, or one that does not answer, is silent.
    pub async fn visit(&self, visit: &Visit, endpoints: &Endpoints) -> Answer {
        match Self::place(endpoints, &visit.witness) {
            Some(url) => self.visit_at(visit, &url).await,
            None => Answer::Silent,
        }
    }

    /// Makes one visit to a URL, over HTTP, HTTPS or TCP as its scheme says.
    pub async fn visit_at(&self, visit: &Visit, url: &str) -> Answer {
        if url.starts_with("tcp://") {
            return self.visit_tcp(visit, url).await;
        }
        let Ok(request) = http::visit(visit) else {
            return Answer::Silent;
        };
        match self.send(url, &request).await {
            Ok(response) => http::answer(visit, &response),
            Err(_) => Answer::Silent,
        }
    }

    async fn visit_tcp(&self, visit: &Visit, url: &str) -> Answer {
        let Ok(bytes) = visit.message.encode_bytes() else {
            return Answer::Silent;
        };
        let is_receipt = visit.message.event.ilk() == "rct";
        let wait = match is_receipt {
            true => Duration::ZERO,
            false => self.timeout,
        };
        match tcp::exchange(url, &bytes, wait).await {
            Ok(_) if is_receipt => Answer::Taken,
            // keripy sends its own inception ahead of its first receipt for an identifier, so
            // the receipt is looked for among what came back.
            Ok(back) => Message::parse_bytes(&back)
                .unwrap_or_default()
                .into_iter()
                .find(|m| m.event.ilk() == "rct" && m.event.said() == visit.message.event.said())
                .map_or(Answer::Silent, |receipt| Answer::Receipt(Box::new(receipt))),
            Err(_) => Answer::Silent,
        }
    }

    /// Makes every visit of a round-robin: each witness is sent the event and answers with its
    /// receipt, and a second pass gives each the receipts gathered after its turn. `log` is the
    /// controller's own, which takes each receipt. Gives the count of visits made. Whether the
    /// receipts met the tally is the round's to say ([`Promulgation::witnessed`]).
    pub async fn promulgate(
        &self,
        round: &mut Promulgation,
        log: &mut Log,
        endpoints: &Endpoints,
    ) -> Result<usize> {
        let mut made = 0;
        while let Some(visit) = round.next() {
            let answer = self.visit(&visit, endpoints).await;
            // An answer that does not verify counts as none: the witness is silent this pass.
            if round.visited(log, answer).is_err() {
                round.visited(log, Answer::Silent)?;
            }
            made += 1;
        }
        Ok(made)
    }

    /// Asks an endpoint for a log, whole or from a sequence number on. The messages are as the
    /// endpoint sent them: a log that takes them in verifies them.
    pub async fn log(&self, url: &str, pre: &str, sn: Option<u128>) -> Result<Vec<Message>> {
        http::messages(&self.send(url, &http::log_query(pre, sn)).await?)
    }

    /// Asks a witness for every receipt it holds for an event, as one receipt message. Nothing
    /// where the witness does not hold the event.
    pub async fn receipts(&self, url: &str, pre: &str, sn: u128) -> Result<Option<Message>> {
        let response = self.send(url, &http::receipt_query(pre, sn)).await?;
        if response.status == 404 {
            return Ok(None);
        }
        Ok(http::messages(&response)?.into_iter().next())
    }

    /// Asks `from`, at `url`, for the key state of `pre` as it holds it. `sign` attaches the
    /// asker's signature to the query. The notice is given once its signature by `from`
    /// verifies; `log` holds the log of `from` where its key rotates.
    ///
    /// The answer is read from the response to the query. A keripy witness answers `204` and
    /// leaves the notice in a mailbox, which is not read here: against one, this is an error.
    pub async fn key_state(
        &self,
        url: &str,
        pre: &str,
        from: &str,
        log: &Log,
        sign: impl FnOnce(Event) -> Message,
    ) -> Result<Notice> {
        let query = sign(http::state_query(pre, from, &crate::now())?);
        let request = http::post(&query, Some(from), "/")?;
        http::key_state(&self.send(url, &request).await?, from, log)
    }
}

/// One request and its answer over a connection that is open.
async fn over<I>(io: I, url: &Url, request: Request) -> Result<Response>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(e) => return failed("the connection failed", e),
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let host = match url.host.contains(':') {
        true => format!("[{}]:{}", url.host, url.port),
        false => format!("{}:{}", url.host, url.port),
    };
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header("Host", host);
    for (name, value) in &request.headers {
        // The length is the body's, and the connection sets it.
        if !name.eq_ignore_ascii_case("Content-Length") && !name.eq_ignore_ascii_case("Host") {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let outgoing = match builder.body(Full::new(Bytes::from(request.body))) {
        Ok(outgoing) => outgoing,
        Err(e) => return failed("the request cannot be sent", e),
    };
    let incoming = match sender.send_request(outgoing).await {
        Ok(incoming) => incoming,
        Err(e) => return failed("the request failed", e),
    };
    let status = incoming.status().as_u16();
    let headers = incoming
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = match Limited::new(incoming.into_body(), MAX_BODY).collect().await {
        Ok(body) => body.to_bytes().to_vec(),
        Err(e) => return failed("the answer's body could not be read", e),
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}
