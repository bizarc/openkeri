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
/// else. For an identifier that moved, it answers each of the two with a redirect to the file
/// at the new location.
///
/// A site holds the files of every host and port alike, by path: the host is the listener's.
#[derive(Default)]
pub struct Site {
    files: RwLock<BTreeMap<String, Held>>,
}

/// What a site holds at a path: a file and its media type, or the URL the file moved to.
enum Held {
    File(&'static str, Vec<u8>),
    Moved(String),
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
        held.insert(document, Held::File(DOCUMENT_TYPE, files.did_json.clone()));
        held.insert(stream, Held::File(STREAM_TYPE, files.keri_cesr.clone()));
    }

    /// Redirects the two files of `old` to those of `to`, in place of what is held for `old`:
    /// the identifier moved, and `to` is its new location. Each file is answered with the
    /// status 308 and the URL of the same file of `to`. It is an error where the two are not
    /// of one KERI identifier, or are one identifier.
    pub fn redirect(&self, old: &Did, to: &Did) -> openkeri_webs::Result<()> {
        if old.aid() != to.aid() || old == to {
            return Err(openkeri_webs::Error(format!(
                "{old} moves to another location of the same KERI identifier, and {to} is not one"
            )));
        }
        let (document, stream) = paths(old);
        let mut held = self.files.write().unwrap_or_else(|e| e.into_inner());
        held.insert(document, Held::Moved(to.document_url()));
        held.insert(stream, Held::Moved(to.stream_url()));
        Ok(())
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
        let (media_type, bytes) = match held.get(path) {
            Some(Held::File(media_type, bytes)) => (media_type, bytes),
            Some(Held::Moved(to)) => {
                let mut answer = Response::status(308);
                answer.headers.push(("Location".into(), to.clone()));
                return answer;
            }
            None => return Response::status(404),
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
