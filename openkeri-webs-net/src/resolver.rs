//! Fetching the two files of an identifier and resolving it with them.

use openkeri::http::Response;
use openkeri::notice::Notice;
use openkeri_net::rustls::RootCertStore;
use openkeri_net::Client;
use openkeri_webs::stream::STREAM_TYPE;
use openkeri_webs::{sn_text, Asked, Did, Elsewhere, Fault, KeyFormat, Resolution};
use std::time::Duration;

/// Resolves a `did:webs` by fetching its two files over HTTPS.
#[derive(Clone)]
pub struct Resolver {
    client: Client,
    equivalents: bool,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

/// A file that was not fetched: the error and its detail.
type Unfetched = (Fault, String);

/// The most redirects one resolution follows.
const REDIRECTS: usize = 3;

impl Resolver {
    /// A resolver that trusts the certificate authorities of Mozilla's root program, and gives
    /// each request thirty seconds.
    pub fn new() -> Self {
        Self {
            client: Client::new(),
            equivalents: true,
        }
    }

    /// A resolver that trusts these roots and no others.
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self {
            client: Client::with_roots(roots),
            equivalents: true,
        }
    }

    /// The same resolver with another limit on the time one request may take.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.client = self.client.timeout(timeout);
        self
    }

    /// The same resolver, which does not fetch the streams of the other locations of an
    /// identifier. It makes two requests for a resolution and finds no fork between locations.
    pub fn without_equivalents(mut self) -> Self {
        self.equivalents = false;
        self
    }

    /// Resolves what was asked for: a `did:webs`, with the parameters of the method or
    /// without. The two files are fetched from the URLs the identifier gives, and the
    /// resolution is that of [`openkeri_webs::resolve`] over their bytes.
    ///
    /// A file is fetched where the answer has the status 200 and a body. The stream must
    /// have the media type `application/cesr`. Where a file was not fetched, the result has
    /// `NOT_FOUND`, or `INVALID_DID_DOCUMENT` for a stream of another media type, and names
    /// the URL.
    ///
    /// A redirect of `did.json` is followed where it is to the `did.json` of another
    /// `did:webs` with the same KERI identifier: the identifier moved. Both files of the new
    /// identifier are then fetched from its own URLs and resolved, and the result names it in
    /// [`Resolution::redirect`]. At most three are followed. Any other redirect is not
    /// followed and fails with `NOT_FOUND`.
    ///
    /// After a resolution succeeds, the stream of each `equivalentId` is fetched and held to
    /// this one ([`openkeri_webs::resolve_with`]): two streams of one identifier that diverge
    /// fail with `INVALID_DID_DOCUMENT`. A stream that is not fetched or does not verify is
    /// passed over.
    pub async fn resolve(&self, asked_for: &str) -> Resolution {
        self.resolve_watched(asked_for, &[]).await
    }

    /// Resolves as [`Resolver::resolve`] does, and holds the stream to each key state notice
    /// as well. The caller asks its watchers for the notices, with
    /// `openkeri_net::Client::key_state`, which verifies each as its watcher's. A notice of
    /// another history of the identifier fails with `INVALID_DID_DOCUMENT`.
    pub async fn resolve_watched(&self, asked_for: &str, notices: &[Notice]) -> Resolution {
        let Ok(asked) = Asked::parse(asked_for) else {
            // Not something to fetch for: the resolution fails with the reason.
            return openkeri_webs::resolve(asked_for, None, None);
        };
        let mut did = asked.did.clone();
        let (mut redirect, mut hops) = (None, 0);
        let (text, did_json, keri_cesr) = loop {
            let (document_url, stream_url) = (did.document_url(), did.stream_url());
            let (document, stream) = tokio::join!(
                self.client.fetch(&document_url),
                self.client.fetch(&stream_url)
            );
            if let Some(next) = moved(&did, &document_url, &document) {
                if hops < REDIRECTS {
                    hops += 1;
                    redirect = Some(next.clone());
                    did = next;
                    continue;
                }
            }
            let did_json = match body(&document_url, document, None) {
                Ok(body) => body,
                Err((fault, detail)) => return Resolution::failed(fault, detail),
            };
            let keri_cesr = match body(&stream_url, stream, Some(STREAM_TYPE)) {
                Ok(body) => body,
                Err((fault, detail)) => return Resolution::failed(fault, detail),
            };
            break (with_parameters(&did, &asked), did_json, keri_cesr);
        };
        let mut resolution = openkeri_webs::resolve(&text, Some(&did_json), Some(&keri_cesr));
        let mut streams: Vec<Vec<u8>> = Vec::new();
        if let (true, Some(metadata)) = (self.equivalents, &resolution.metadata) {
            for equivalent in &metadata.equivalent {
                let Ok(other) = Did::parse(equivalent) else {
                    continue;
                };
                let url = other.stream_url();
                if let Ok(stream) = body(&url, self.client.fetch(&url).await, Some(STREAM_TYPE)) {
                    streams.push(stream);
                }
            }
        }
        if resolution.error.is_none() && (!streams.is_empty() || !notices.is_empty()) {
            let streams: Vec<&[u8]> = streams.iter().map(Vec::as_slice).collect();
            let elsewhere = Elsewhere {
                streams: &streams,
                notices,
            };
            resolution =
                openkeri_webs::resolve_with(&text, Some(&did_json), Some(&keri_cesr), &elsewhere);
        }
        resolution.redirect = redirect.map(|did| did.to_string());
        resolution
    }
}

/// What was asked for, of another location of the identifier: the same parameters.
fn with_parameters(did: &Did, asked: &Asked) -> String {
    let mut text = did.to_string();
    let mut mark = '?';
    if let Some(version) = asked.version {
        text.push_str(&format!("{mark}versionId={}", sn_text(version)));
        mark = '&';
    }
    if asked.keys != KeyFormat::default() {
        text.push_str(&format!("{mark}transformKeys={}", asked.keys.name()));
    }
    text
}

/// The identifier that the answer for a `did.json` redirects to, where it redirects to the
/// `did.json` of another `did:webs` with the same KERI identifier. A `Location` that is a
/// path is read at the host that answered.
fn moved(did: &Did, url: &str, answer: &openkeri::Result<Response>) -> Option<Did> {
    let answer = answer.as_ref().ok()?;
    if !(300..400).contains(&answer.status) {
        return None;
    }
    let location = header(answer, "location")?;
    let target = if location.starts_with('/') && !location.starts_with("//") {
        let host = url.strip_prefix("https://")?.split('/').next()?;
        format!("https://{host}{location}")
    } else {
        location.to_string()
    };
    let next = Did::of_document_url(&target).ok()?;
    (next.aid() == did.aid() && &next != did).then_some(next)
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
            "{url} redirects to {to} with the status {}. A redirect is followed from the did.json of an identifier to the did.json of another location of the same KERI identifier, at most three times, and this is not one",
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
