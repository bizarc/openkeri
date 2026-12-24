use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body as _;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{Event, Message};
use openkeri::http::{self, Introduced, Request, Response, Url};
use openkeri::kel::Log;
use openkeri::keys;
use openkeri::ledger::{Entry, Found};
use openkeri::mailbox::{self, Delivery, Reach, Way};
use openkeri::notice::Notice;
use openkeri::watch::Evidence;
use openkeri::witness::{Answer, Promulgation, Visit};
use openkeri::Result;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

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
        self.exchange_for(url, request, None).await
    }

    /// One request and its answer. With `quiet`, the answer's body is read as it arrives and
    /// is taken as whole once nothing has come for that long, or when the client's time for a
    /// request is up: the way to read an answer its server keeps open.
    async fn exchange_for(
        &self,
        url: &Url,
        request: Request,
        quiet: Option<Duration>,
    ) -> Result<Response> {
        let reading = quiet.map(|quiet| (quiet, tokio::time::Instant::now() + self.timeout));
        let work = async {
            let Ok(tcp) = TcpStream::connect((url.host.as_str(), url.port)).await else {
                return failed("no connection", format!("{}:{}", url.host, url.port));
            };
            match url.scheme.as_str() {
                "http" => over(TokioIo::new(tcp), url, request, reading).await,
                "https" => {
                    let Ok(name) = ServerName::try_from(url.host.clone()) else {
                        return failed("not a host name", &url.host);
                    };
                    let connector = TlsConnector::from(self.tls.clone());
                    match connector.connect(name, tcp).await {
                        Ok(tls) => over(TokioIo::new(tls), url, request, reading).await,
                        Err(e) => failed("the TLS handshake failed", e),
                    }
                }
                other => failed("requests go over http or https, not", other),
            }
        };
        // An answer read as it arrives ends by its own clock, a little inside this one.
        let limit = match quiet {
            Some(_) => self.timeout + Duration::from_secs(5),
            None => self.timeout,
        };
        match tokio::time::timeout(limit, work).await {
            Ok(answer) => answer,
            Err(_) => failed("no answer in time from", &url.host),
        }
    }

    /// Reads a mailbox: sends the signed query ([`openkeri::mailbox::query`]) to the host at
    /// `url` and gives the messages that came back. The host may keep the connection open; the
    /// answer is taken as whole once a message has come and nothing has for `quiet`, or when
    /// the client's time for a request is up. The caller moves its places past what it was
    /// given with [`openkeri::mailbox::read`], and takes each message in as it would any
    /// other: a mailbox is not trusted for what it holds.
    pub async fn mailbox(
        &self,
        url: &str,
        query: &Message,
        quiet: Duration,
    ) -> Result<Vec<Delivery>> {
        let url = Url::parse(url)?;
        let mut request = http::post(query, None, "/")?;
        request.path = url.at(&request.path);
        let response = self.exchange_for(&url, request, Some(quiet)).await?;
        match response.status {
            200 => Ok(mailbox::deliveries(&response.body)),
            status => failed(
                "the mailbox query was refused",
                format!("{status} {}", response.reason()),
            ),
        }
    }

    /// Reads a mailbox as a plain stream: sends the signed query with a request for the
    /// messages as they are, and gives them, text or not, one after the other. `places` is
    /// moved to where the host says the reader now is in each topic. A host of keripy, which
    /// answers only with server-sent events, is read with [`Client::mailbox`].
    pub async fn mailbox_stream(
        &self,
        url: &str,
        query: &Message,
        places: &mut BTreeMap<String, u64>,
    ) -> Result<Vec<u8>> {
        let mut request = http::post(query, None, "/")?;
        request
            .headers
            .push((mailbox::ACCEPT.into(), http::CESR_STREAM.into()));
        let response = self.send(url, &request).await?;
        match (response.status, response.header(mailbox::NEXT)) {
            (200, Some(next)) => {
                mailbox::placed(places, next);
                Ok(response.body)
            }
            (200, None) => failed(
                "the host did not answer with a plain stream",
                response.header("Content-Type").unwrap_or("no content type"),
            ),
            (status, _) => failed(
                "the mailbox query was refused",
                format!("{status} {}", response.reason()),
            ),
        }
    }

    /// The evidence of duplicity a watcher holds against an identifier: none where it holds
    /// none. A judge weighs each piece against logs of its own ([`openkeri::watch::judge`]).
    pub async fn duplicity(&self, url: &str, pre: &str) -> Result<Vec<Evidence>> {
        let response = self.send(url, &http::duplicity_query(pre)).await?;
        match response.status {
            200 | 204 => http::evidence(&response),
            status => failed(
                "the duplicity query was refused",
                format!("{status} {}", response.reason()),
            ),
        }
    }

    /// Sends a message to `recipient` the way its records say it is reached
    /// ([`openkeri::mailbox::reach`]): as it is to each endpoint of its own, and wrapped in a
    /// forwarding message for each host that keeps its mailbox; or, where it has neither,
    /// wrapped for one of its witnesses, tried in turn until one takes it. `sign` signs the
    /// forwarding message as `sender`; a message sent as it is carries its own signatures.
    /// Gives the identifiers of the hosts that took it, and fails where none did.
    #[allow(clippy::too_many_arguments)]
    pub async fn deliver(
        &self,
        endpoints: &Endpoints,
        log: &Log,
        sender: &str,
        recipient: &str,
        topic: &str,
        message: &Message,
        sign: impl Fn(Message) -> Message,
    ) -> Result<Vec<String>> {
        let (hosts, all) = match mailbox::reach(endpoints, log, recipient)? {
            Reach::Each(each) => (each, true),
            Reach::OneOf(witnesses) => (
                witnesses.into_iter().map(|w| (Way::Forward, w)).collect(),
                false,
            ),
            Reach::Unknown => {
                return failed("no endpoint, mailbox or witness is known for", recipient)
            }
        };
        let now = crate::now();
        let forward = sign(mailbox::forwarding(
            sender, &now, recipient, topic, message,
        )?);
        let (mut took, mut last) = (Vec::new(), None);
        for (way, host) in hosts {
            let url = match Self::place(endpoints, &host) {
                Ok(Some(url)) if !url.starts_with("tcp://") => url,
                Ok(_) => continue,
                Err(e) => {
                    last = Some(e.0);
                    continue;
                }
            };
            let sent = match way {
                Way::Direct => message,
                Way::Forward => &forward,
            };
            match self.post(&url, sent, Some(&host)).await {
                Ok(response) if response.status < 300 => {
                    took.push(host);
                    if !all {
                        break;
                    }
                }
                Ok(response) => last = Some(format!("{} {}", response.status, response.reason())),
                Err(e) => last = Some(e.0),
            }
        }
        match (took.is_empty(), last) {
            (false, _) => Ok(took),
            (true, Some(why)) => failed("no host took the message", why),
            (true, None) => failed("no URL over http is known for the hosts of", recipient),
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

    /// Sends a stream as [`Client::publish`] does and gives the messages the party answered
    /// with. A witness that is one of a registry's backers answers each event of the registry
    /// it signs with the event and its signature.
    pub async fn submit(&self, url: &str, stream: &[u8]) -> Result<Vec<Message>> {
        let response = self.send(url, &http::put(stream, "/")).await?;
        match response.status {
            204 => Ok(Vec::new()),
            200..=299 => http::messages(&response),
            status => failed(
                "the stream was refused",
                format!("{status} {}", response.reason()),
            ),
        }
    }

    /// Sends a witness that requires codes an operator's signed admission or withdrawal of a
    /// controller ([`openkeri::endpoint::Endpoints::admission_reply`]), after the operator's
    /// log, with its receipts, so the witness can check the signature. This is the admission
    /// port's work done over the public network. The witness acts on it where its operators
    /// include the signer, and answers the same either way: the controller's `POST /aids`
    /// succeeding is how an admission is confirmed.
    pub async fn admit(&self, url: &str, operator_log: &[u8], reply: &Message) -> Result<()> {
        let mut stream = operator_log.to_vec();
        stream.extend(reply.encode_bytes()?);
        self.publish(url, &stream).await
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
                        Introduced::Endpoints(oobi.proven(endpoints, log)?)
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
    /// `http` or `tcp`, in that order. An error where the store behind `endpoints` does not
    /// give the replies back.
    pub fn place(endpoints: &Endpoints, eid: &str) -> Result<Option<String>> {
        let locations = endpoints.locations(eid)?;
        Ok(["https", "http", "tcp"]
            .iter()
            .find_map(|scheme| locations.iter().find(|l| l.scheme == *scheme))
            .map(|location| location.url.clone()))
    }

    /// Makes one visit of a round-robin or of a witness's gossip, to the witness's URL
    /// ([`Client::place`]). A witness with no URL, or one that does not answer, is silent.
    pub async fn visit(&self, visit: &Visit, endpoints: &Endpoints) -> Answer {
        match Self::place(endpoints, &visit.witness) {
            Ok(Some(url)) => self.visit_at(visit, &url).await,
            _ => Answer::Silent,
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

    /// Asks the ledger registrar `registrar`, at `url`, what its ledger holds for an entry.
    /// The answer counts only as the registrar's own word: it must be signed with the key
    /// the registrar is named by, and name the registrar and the entry asked for. An answer
    /// that is not is an error, whatever it says.
    ///
    /// This is for a ledger only its registrar can read. A validator that can read the ledger
    /// itself does that instead ([`openkeri::ledger::Read`]).
    pub async fn ledger(&self, url: &str, registrar: &str, entry: &Entry) -> Result<Found> {
        let path = format!(
            "/ledger?pre={}&sn={}&said={}",
            entry.pre, entry.sn, entry.said
        );
        let response = self.send(url, &Request::get(&path)).await?;
        match response.status {
            200 => {}
            404 => return Ok(Found::Absent),
            status => {
                return Err(openkeri::Error(format!(
                    "the registrar answered {status}: {}",
                    response.reason()
                )))
            }
        }
        let refused = |why: &str| Err(openkeri::Error(format!("the ledger answer {why}")));
        let Some(signature) = response.header(crate::host::LEDGER_SIGNATURE) else {
            return refused("is not signed");
        };
        let (_, raw) = openkeri::cesr::decode(signature)?;
        if !keys::verify(registrar, &response.body, &raw)? {
            return refused("is not signed by the registrar");
        }
        let answer: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| openkeri::Error(format!("the ledger answer is not JSON: {e}")))?;
        let names = answer["r"] == registrar
            && answer["i"] == entry.pre.as_str()
            && answer["s"] == format!("{:x}", entry.sn).as_str()
            && answer["d"] == entry.said.as_str();
        if !names {
            return refused("is for another registrar or another entry");
        }
        match (answer["ref"].as_str(), answer["final"].as_bool()) {
            (Some(reference), Some(true)) => Ok(Found::Final(reference.to_string())),
            (Some(reference), Some(false)) => Ok(Found::Pending(reference.to_string())),
            _ => refused("gives no reference or does not say whether the entry is final"),
        }
    }

    /// Asks `from`, at `url`, for the key state of `pre` as it holds it. `sign` attaches the
    /// asker's signature to the query. The notice is given once its signature by `from`
    /// verifies; `log` holds the log of `from` where its key rotates.
    ///
    /// The answer is read from the response to the query. A keripy witness answers `204` and
    /// leaves the notice in the asker's mailbox: against one, use
    /// [`Client::key_state_by_mailbox`].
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

    /// Asks `from`, at `url`, for the key state of `pre`, and reads the answer from the
    /// mailbox `from` keeps for `asker`, which is where a keripy witness leaves it. `asker` is
    /// an identifier whose log `from` holds, and `sign` attaches its signature to each of the
    /// two queries. `places` holds the asker's place in each topic of that mailbox and is moved
    /// past what was read. Nothing where no notice for `pre` came within `quiet`.
    #[allow(clippy::too_many_arguments)]
    pub async fn key_state_by_mailbox(
        &self,
        url: &str,
        pre: &str,
        from: &str,
        asker: &str,
        log: &Log,
        places: &mut BTreeMap<String, u64>,
        quiet: Duration,
        sign: impl Fn(Event) -> Message,
    ) -> Result<Option<Notice>> {
        let now = crate::now();
        let query = sign(http::state_query(pre, from, &now)?);
        let asked = self
            .send(url, &http::post(&query, Some(from), "/")?)
            .await?;
        if !(200..300).contains(&asked.status) {
            return failed(
                "the key state query was refused",
                format!("{} {}", asked.status, asked.reason()),
            );
        }
        places.entry("/reply".into()).or_insert(0);
        let reads = sign(mailbox::query(asker, &now, asker, from, places)?);
        let deliveries = self.mailbox(url, &reads, quiet).await?;
        mailbox::read(places, &deliveries);
        for delivery in deliveries.iter().rev().filter(|d| d.topic == "/reply") {
            let notice = http::key_state(&Response::stream(delivery.message.clone()), from, log);
            if let Ok(notice) = notice {
                if notice.pre == pre {
                    return Ok(Some(notice));
                }
            }
        }
        Ok(None)
    }
}

/// One request and its answer over a connection that is open.
async fn over<I>(
    io: I,
    url: &Url,
    request: Request,
    reading: Option<(Duration, tokio::time::Instant)>,
) -> Result<Response>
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
    // The body may be a secret for witness codes: this copy is wiped once it is sent.
    let outgoing = match builder.body(Full::new(Bytes::from_owner(Zeroizing::new(request.body)))) {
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
    // An answer that says it is over the limit is refused before any of it is read.
    if incoming.body().size_hint().lower() > MAX_BODY as u64 {
        return failed("the answer's body is larger than is read", MAX_BODY);
    }
    let body = match reading {
        None => match Limited::new(incoming.into_body(), MAX_BODY).collect().await {
            Ok(body) => body.to_bytes().to_vec(),
            Err(e) => return failed("the answer's body could not be read", e),
        },
        Some((quiet, until)) => {
            let mut incoming = incoming.into_body();
            let mut body = Vec::new();
            loop {
                // Until something whole has come the wait is the client's; after, `quiet`.
                let whole = !mailbox::deliveries(&body).is_empty();
                let now = tokio::time::Instant::now();
                let wait = match whole {
                    true => quiet.min(until.saturating_duration_since(now)),
                    false => until.saturating_duration_since(now),
                };
                match tokio::time::timeout(wait, incoming.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref() {
                            body.extend_from_slice(data);
                        }
                        if body.len() > MAX_BODY {
                            return failed("the answer is larger than is read", MAX_BODY);
                        }
                    }
                    // Ended, failed, or quiet: what came is the answer.
                    _ => break,
                }
            }
            body
        }
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}
