//! Serving the two files of each identifier a controller publishes.

use openkeri::http::{Request, Response};
use openkeri_net::rustls::ServerConfig;
use openkeri_net::Handler;
use openkeri_webs::stream::STREAM_TYPE;
use openkeri_webs::{Did, Published};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;

/// The media type `did.json` is served with: the one the reference implementation serves.
pub const DOCUMENT_TYPE: &str = "application/json";

/// The files of the identifiers published at one host: for each, `did.json` and `keri.cesr`
/// under the path the identifier gives. It answers a `GET` for a file it holds and nothing
/// else.
///
/// A site holds the files of every host and port alike, by path: the host is the listener's.
#[derive(Default)]
pub struct Site {
    files: RwLock<BTreeMap<String, (&'static str, Vec<u8>)>>,
}

impl Site {
    /// A site with no files.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes the two files of an identifier, in place of the ones held for it. Both are
    /// put in at once, so no request finds the document of one time beside the stream of
    /// another.
    pub fn publish(&self, did: &Did, files: &Published) {
        let (document, stream) = paths(did);
        let mut held = self.files.write().unwrap_or_else(|e| e.into_inner());
        held.insert(document, (DOCUMENT_TYPE, files.did_json.clone()));
        held.insert(stream, (STREAM_TYPE, files.keri_cesr.clone()));
    }

    /// Takes the files of an identifier away. True where they were held.
    pub fn withdraw(&self, did: &Did) -> bool {
        let (document, stream) = paths(did);
        let mut held = self.files.write().unwrap_or_else(|e| e.into_inner());
        let had = held.remove(&document).is_some();
        held.remove(&stream).is_some() || had
    }

    /// The paths of the files held, in order.
    pub fn paths(&self) -> Vec<String> {
        let held = self.files.read().unwrap_or_else(|e| e.into_inner());
        held.keys().cloned().collect()
    }
}

/// The paths of the two files of an identifier: the part of each URL after the host.
fn paths(did: &Did) -> (String, String) {
    let path = |url: String| {
        let after = url.strip_prefix("https://").unwrap_or(&url);
        after[after.find('/').unwrap_or(after.len())..].to_string()
    };
    (path(did.document_url()), path(did.stream_url()))
}

impl Handler for Site {
    fn request(&self, request: Request) -> Response {
        if request.method != "GET" {
            let mut answer = Response::status(405);
            answer.headers.push(("Allow".into(), "GET".into()));
            return answer;
        }
        // A file has no query: the path alone names it.
        let path = request.path.split('?').next().unwrap_or("");
        let held = self.files.read().unwrap_or_else(|e| e.into_inner());
        let Some((media_type, bytes)) = held.get(path) else {
            return Response::status(404);
        };
        let mut answer = Response::status(200);
        answer.headers = vec![
            ("Content-Type".into(), (*media_type).into()),
            // Any page may fetch the files: they are public, and a resolver in a browser
            // needs them.
            ("Access-Control-Allow-Origin".into(), "*".into()),
            // The files change with each event, so a cache asks again.
            ("Cache-Control".into(), "no-cache".into()),
        ];
        answer.body = bytes.clone();
        answer
    }
}

/// Serves a site over HTTPS on a listener, until the task is dropped. The method has no URL
/// that is not HTTPS, so this takes a TLS configuration and has no plain form. A site behind
/// a proxy that ends TLS is a [`Handler`], for `openkeri_net::serve`.
pub async fn serve(
    listener: TcpListener,
    site: Arc<Site>,
    tls: Arc<ServerConfig>,
) -> std::io::Result<()> {
    openkeri_net::serve(listener, site, Some(tls)).await
}
