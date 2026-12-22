//! The network: requests over HTTP and HTTPS through `openkeri-net`. The JSON interface says
//! what to send and reads what comes back; this module only carries it.

use std::time::Duration;

use openkeri::http::Request;
use openkeri_net::Client;
use serde_json::{json, Map, Value};

use crate::log::{bytes_of, given};
use crate::{fail, Result};

/// How long one request may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Runs one piece of network work to its end.
pub fn block<T>(work: impl std::future::Future<Output = T>) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .or_else(|e| fail(format!("could not start the network: {e}")))?;
    Ok(runtime.block_on(work))
}

fn client() -> Client {
    Client::new().timeout(TIMEOUT)
}

/// An answer as the interface takes it: `status`, `headers` (a map) and `body`.
fn answered(response: openkeri::http::Response) -> Map<String, Value> {
    let headers: Map<String, Value> = response
        .headers
        .into_iter()
        .map(|(name, value)| (name, json!(value)))
        .collect();
    let mut answer = Map::new();
    answer.insert("status".into(), json!(response.status));
    answer.insert("headers".into(), Value::Object(headers));
    answer.insert("body".into(), given(&response.body));
    answer
}

/// The answer to a `GET` of a URL.
pub fn get(url: &str) -> Result<Map<String, Value>> {
    let response = block(client().fetch(url))??;
    Ok(answered(response))
}

/// Sends a request the interface wrote (`method`, `path`, `headers`, `body`) to an endpoint's
/// URL, and gives the answer as the interface takes it. Nothing where the endpoint did not
/// answer.
pub fn send(url: &str, request: &Value) -> Result<Option<Map<String, Value>>> {
    let headers = request["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string()))
        .collect();
    let request = Request {
        method: request["method"].as_str().unwrap_or("POST").to_string(),
        path: request["path"].as_str().unwrap_or("/").to_string(),
        headers,
        body: bytes_of(&request["body"])?,
    };
    Ok(block(client().send(url, &request))?.ok().map(answered))
}

/// Sends a request to an endpoint's URL and gives its answer.
pub fn ask(url: &str, request: &Request) -> Result<openkeri::http::Response> {
    block(client().send(url, request))?
}

/// Posts one message to an endpoint's `/`, naming the host it is for. Gives the status, and
/// the reason the host gave where it refused.
pub fn post(
    url: &str,
    message: &openkeri::event::Message,
    destination: &str,
) -> Result<(u16, String)> {
    let response = block(client().post(url, message, Some(destination)))??;
    Ok((
        response.status,
        String::from_utf8_lossy(&response.body).trim().to_string(),
    ))
}

/// Hands a whole stream, such as a key event log with its receipts, to an endpoint.
pub fn publish(url: &str, stream: &[u8]) -> Result<()> {
    block(client().publish(url, stream))?
}

/// Hands a stream to an endpoint and gives the messages it answers with: a witness that is
/// one of a registry's backers answers each event of the registry it signs. `authorization` is
/// the code for a witness that asks for one.
pub fn submit(
    url: &str,
    stream: &[u8],
    authorization: Option<String>,
) -> Result<Vec<openkeri::event::Message>> {
    let mut request = openkeri::http::put(stream, "/");
    if let Some(header) = authorization {
        request.headers.push(("Authorization".into(), header));
    }
    let response = ask(url, &request)?;
    match response.status {
        204 => Ok(Vec::new()),
        200..=299 => openkeri::http::messages(&response),
        status => fail(format!(
            "the stream was refused: {status} {}",
            response.reason()
        )),
    }
}

/// Reads a mailbox with a signed query. The answer is taken once a message has come and nothing
/// more has for a second, or after `wait` where nothing comes.
pub fn mailbox(
    url: &str,
    query: &openkeri::event::Message,
    wait: Duration,
) -> Result<Vec<openkeri::mailbox::Delivery>> {
    let client = Client::new().timeout(wait.max(Duration::from_secs(1)));
    block(client.mailbox(url, query, Duration::from_secs(1)))?
}
