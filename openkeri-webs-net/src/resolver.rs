//! Fetching the two files of an identifier and resolving it with them.

use openkeri::http::Response;
use openkeri_net::rustls::RootCertStore;
use openkeri_net::Client;
use openkeri_webs::stream::STREAM_TYPE;
use openkeri_webs::{Asked, Fault, Resolution};
use std::time::Duration;

/// Resolves a `did:webs` by fetching its two files over HTTPS.
#[derive(Clone)]
pub struct Resolver {
    client: Client,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

/// A file that was not fetched: the error and its detail.
type Unfetched = (Fault, String);

impl Resolver {
    /// A resolver that trusts the certificate authorities of Mozilla's root program, and gives
    /// each request thirty seconds.
    pub fn new() -> Self {
        Self {
            client: Client::new(),
        }
    }

    /// A resolver that trusts these roots and no others.
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self {
            client: Client::with_roots(roots),
        }
    }

    /// The same resolver with another limit on the time one request may take.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.client = self.client.timeout(timeout);
        self
    }

    /// Resolves what was asked for: a `did:webs`, with the parameters of the method or
    /// without. The two files are fetched from the URLs the identifier gives, and the
    /// resolution is that of [`openkeri_webs::resolve`] over their bytes.
    ///
    /// A file is fetched where the answer has the status 200 and a body. The stream must
    /// have the media type `application/cesr`. A redirect is not followed. Where a file was
    /// not fetched, the result has `NOT_FOUND`, or `INVALID_DID_DOCUMENT` for a stream of
    /// another media type, and names the URL.
    pub async fn resolve(&self, asked_for: &str) -> Resolution {
        let Ok(asked) = Asked::parse(asked_for) else {
            // Not something to fetch for: the resolution fails with the reason.
            return openkeri_webs::resolve(asked_for, None, None);
        };
        let (document_url, stream_url) = (asked.did.document_url(), asked.did.stream_url());
        let (document, stream) = tokio::join!(
            self.client.fetch(&document_url),
            self.client.fetch(&stream_url)
        );
        let did_json = match body(&document_url, document, None) {
            Ok(body) => body,
            Err((fault, detail)) => return Resolution::failed(fault, detail),
        };
        let keri_cesr = match body(&stream_url, stream, Some(STREAM_TYPE)) {
            Ok(body) => body,
            Err((fault, detail)) => return Resolution::failed(fault, detail),
        };
        openkeri_webs::resolve(asked_for, Some(&did_json), Some(&keri_cesr))
    }
}

/// The body of a fetched file, where the answer is one that gives the file.
fn body(
    url: &str,
    answer: openkeri::Result<Response>,
    media_type: Option<&str>,
) -> Result<Vec<u8>, Unfetched> {
    let answer = match answer {
        Ok(answer) => answer,
        Err(e) => return Err((Fault::NotFound, format!("{url} was not fetched: {e}"))),
    };
    if (300..400).contains(&answer.status) {
        let to = header(&answer, "location").unwrap_or("a place it does not name");
        let detail = format!(
            "{url} redirects to {to} with the status {}, and a redirect is not followed",
            answer.status
        );
        return Err((Fault::NotFound, detail));
    }
    if answer.status != 200 {
        let detail = format!("{url} was answered with the status {}", answer.status);
        return Err((Fault::NotFound, detail));
    }
    if answer.body.is_empty() {
        return Err((Fault::NotFound, format!("{url} was answered with no body")));
    }
    if let Some(expected) = media_type {
        let stated = header(&answer, "content-type").unwrap_or("");
        let essence = stated.split(';').next().unwrap_or("").trim();
        if !essence.eq_ignore_ascii_case(expected) {
            let detail = format!(
                "{url} has the media type '{stated}', and a KERI event stream has {expected}"
            );
            return Err((Fault::InvalidDidDocument, detail));
        }
    }
    Ok(answer.body)
}

fn header<'a>(answer: &'a Response, name: &str) -> Option<&'a str> {
    answer
        .headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
