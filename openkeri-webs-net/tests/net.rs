//! A `did:webs` over sockets: this crate's resolver against this crate's site, over HTTPS on
//! the loopback address, and against servers that answer what a host should not.

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, seal, Event, Inception, Message};
use openkeri::http::{Request, Response};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::tel::{self, Registries};
use openkeri_net::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use openkeri_net::rustls::{RootCertStore, ServerConfig};
use openkeri_net::Handler;
use openkeri_webs::{aliases, publish, Controller, Did, Fault, Published};
use openkeri_webs_net::{serve, Resolver, Site, DOCUMENT_TYPE};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

// A certificate for `localhost` and 127.0.0.1, signed by itself, and its key. Both were made
// for tests and guard nothing.
const CERTIFICATE: &[u8] = include_bytes!("data/localhost.cert.der");
const KEY: &[u8] = include_bytes!("data/localhost.key.der");
const DT: &str = "2026-12-25T10:00:00.000000+00:00";

fn tls() -> Arc<ServerConfig> {
    let provider = Arc::new(openkeri_net::rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(CERTIFICATE.to_vec())], key)
        .unwrap();
    Arc::new(config)
}

/// A resolver that trusts the test certificate and nothing else.
fn trusting() -> Resolver {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CERTIFICATE.to_vec()))
        .unwrap();
    Resolver::with_roots(roots).timeout(Duration::from_secs(5))
}

/// The two files of an identifier with the key `n`, published at `localhost` and a port, under
/// a path.
fn files(n: u8, port: u16, path: &[&str]) -> (Did, Published) {
    files_at("localhost", n, port, path)
}

fn files_at(host: &str, n: u8, port: u16, path: &[&str]) -> (Did, Published) {
    let key = Signer::from_seed(&[n; 32], true);
    let next = Signer::from_seed(&[n + 100; 32], true);
    let sign = |log: &mut Log, event: &Event| {
        let message = Message::new(event.clone(), vec![key.sign_indexed(&event.raw, 0)]);
        log.process(message).unwrap();
    };
    let mut log = Log::new();
    let terms = Inception::single(&key.public_key(), &key_digest(&next.public_key()));
    let icp = incept(&terms).unwrap();
    sign(&mut log, &icp);
    let did = Did::new(host, Some(port), path, icp.pre()).unwrap();
    let mut registries = Registries::new();
    let vcp = tel::registry_incept(icp.pre(), "0ABhY2Rjc3BlY3dvcmtyYXdh").unwrap();
    let ixn1 = interact(
        icp.pre(),
        1,
        icp.said(),
        vec![seal(vcp.pre(), 0, vcp.said())],
    )
    .unwrap();
    sign(&mut log, &ixn1);
    registries.process(vcp.clone(), &log).unwrap();
    let ids = [did.to_string(), did.web()];
    let credential = aliases::designate(icp.pre(), vcp.pre(), &ids, DT).unwrap();
    let iss = tel::issue(credential.said(), vcp.pre(), DT).unwrap();
    let ixn2 = interact(
        icp.pre(),
        2,
        ixn1.said(),
        vec![seal(iss.pre(), 0, iss.said())],
    )
    .unwrap();
    sign(&mut log, &ixn2);
    registries.process(iss, &log).unwrap();
    let endpoints = Endpoints::new();
    let credentials = [credential];
    let controller = Controller {
        log: &log,
        endpoints: &endpoints,
        registries: &registries,
        credentials: &credentials,
        delegator_oobi: None,
    };
    let published = publish(&did, &controller).unwrap();
    (did, published)
}

/// A listener on the loopback address, and its port.
async fn bound() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// A site over HTTPS, and its port.
async fn site() -> (Arc<Site>, u16) {
    let (listener, port) = bound().await;
    let site = Arc::new(Site::new());
    tokio::spawn(serve(listener, site.clone(), tls()));
    (site, port)
}

/// A host that answers each request by a function, over HTTPS, and counts the requests.
struct Host<F>(F, AtomicUsize);

impl<F: Fn(&Request) -> Response + Send + Sync + 'static> Handler for Host<F> {
    fn request(&self, request: Request) -> Response {
        self.1.fetch_add(1, Ordering::SeqCst);
        (self.0)(&request)
    }
}

async fn host<F>(answer: F) -> (Arc<Host<F>>, u16)
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let (listener, port) = bound().await;
    let host = Arc::new(Host(answer, AtomicUsize::new(0)));
    tokio::spawn(openkeri_net::serve(listener, host.clone(), Some(tls())));
    (host, port)
}

fn file(media_type: &str, body: &[u8]) -> Response {
    let mut answer = Response::status(200);
    answer
        .headers
        .push(("Content-Type".into(), media_type.into()));
    answer.body = body.to_vec();
    answer
}

/// The resolution failed with this error, in words that have `why`.
async fn fails(resolver: &Resolver, asked: &str, fault: Fault, why: &str) {
    let resolution = resolver.resolve(asked).await;
    let (got, detail) = resolution.error.clone().expect("a failure");
    assert_eq!(got, fault, "{detail}");
    assert!(detail.contains(why), "failed with: {detail}");
    assert!(resolution.document.is_none() && resolution.metadata.is_none());
}

#[tokio::test]
async fn an_identifier_is_resolved_over_https() {
    let (site, port) = site().await;
    let (did, published) = files(1, port, &[]);
    assert_eq!(
        did.document_url(),
        format!("https://localhost:{port}/{}/did.json", did.aid())
    );
    site.publish(&did, &published);
    let resolution = trusting().resolve(did.as_str()).await;
    assert_eq!(resolution.error, None);
    assert_eq!(
        resolution.document.as_ref(),
        Some(&published.derived.document)
    );
    assert_eq!(
        resolution.metadata.as_ref(),
        Some(&published.derived.metadata)
    );
    // With the parameters of the method.
    let asked = format!("{did}?versionId=2&transformKeys=CesrKey");
    let resolution = trusting().resolve(&asked).await;
    assert_eq!(
        resolution.document.unwrap()["verificationMethod"][0]["type"],
        "CesrKey"
    );
    // Before the designation there was no alias.
    let asked = format!("{did}?versionId=1");
    fails(
        &trusting(),
        &asked,
        Fault::InvalidDidDocument,
        "designated aliases",
    )
    .await;
    fails(
        &trusting(),
        &format!("{did}?versionId=3"),
        Fault::NotFound,
        "no event",
    )
    .await;

    // A second identifier at the same host, under a path.
    let (under, theirs) = files(2, port, &["users", "alice"]);
    site.publish(&under, &theirs);
    assert_eq!(site.paths(), {
        let mut paths = vec![
            format!("/{}/did.json", did.aid()),
            format!("/{}/keri.cesr", did.aid()),
            format!("/users/alice/{}/did.json", under.aid()),
            format!("/users/alice/{}/keri.cesr", under.aid()),
        ];
        paths.sort();
        paths
    });
    let resolution = trusting().resolve(under.as_str()).await;
    assert_eq!(resolution.document.as_ref(), Some(&theirs.derived.document));
    // The same identifier without its path is not published.
    let bare = Did::new("localhost", Some(port), &[], under.aid()).unwrap();
    fails(
        &trusting(),
        bare.as_str(),
        Fault::NotFound,
        "the status 404",
    )
    .await;

    // Withdrawn, it no longer resolves, and the other still does.
    assert!(site.withdraw(&did));
    assert!(!site.withdraw(&did));
    fails(&trusting(), did.as_str(), Fault::NotFound, "the status 404").await;
    assert!(trusting().resolve(under.as_str()).await.document.is_some());
}

#[tokio::test]
async fn a_host_that_is_not_trusted_or_not_https_is_not_asked() {
    let (site, port) = site().await;
    let (did, published) = files(1, port, &[]);
    site.publish(&did, &published);
    // The public roots do not have the test certificate.
    let public = Resolver::new().timeout(Duration::from_secs(5));
    fails(
        &public,
        did.as_str(),
        Fault::NotFound,
        "the TLS handshake failed",
    )
    .await;

    // The same site over plain HTTP: the resolver asks over HTTPS and nothing else.
    let (listener, port) = bound().await;
    let plain = Arc::new(Site::new());
    let (did, published) = files(1, port, &[]);
    plain.publish(&did, &published);
    tokio::spawn(openkeri_net::serve(listener, plain, None));
    fails(
        &trusting(),
        did.as_str(),
        Fault::NotFound,
        "the TLS handshake failed",
    )
    .await;

    // No server at all.
    let (listener, port) = bound().await;
    drop(listener);
    let (did, _) = files(1, port, &[]);
    fails(&trusting(), did.as_str(), Fault::NotFound, "no connection").await;
}

#[tokio::test]
async fn what_is_no_did_webs_is_refused_before_any_request() {
    let (host, port) = host(|_| Response::status(404)).await;
    let (did, _) = files(1, port, &[]);
    let resolver = trusting();
    fails(
        &resolver,
        &did.web(),
        Fault::MethodNotSupported,
        "did:webs:",
    )
    .await;
    fails(&resolver, &format!("{did}x"), Fault::InvalidDid, "").await;
    fails(
        &resolver,
        &format!("{did}?versionId=x"),
        Fault::InvalidDidUrl,
        "",
    )
    .await;
    let asked = format!("{did}?transformKeys=Multikey");
    fails(&resolver, &asked, Fault::FeatureNotSupported, "").await;
    assert_eq!(host.1.load(Ordering::SeqCst), 0);
    // A did:webs is asked for, with one request for each file.
    fails(&resolver, did.as_str(), Fault::NotFound, "the status 404").await;
    assert_eq!(host.1.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_answer_that_is_not_the_file_is_refused() {
    // The files of the same identifier as published at another port.
    let (_, published) = files(1, 443, &[]);
    let (did_json, keri_cesr) = (published.did_json.clone(), published.keri_cesr.clone());

    // A host for each way of answering. The identifier is published at the host's port.
    async fn at<F>(n: u8, answer: impl Fn(Published) -> F) -> (Did, Arc<Host<F>>)
    where
        F: Fn(&Request) -> Response + Send + Sync + 'static,
    {
        let (listener, port) = bound().await;
        let (did, published) = files(n, port, &[]);
        let host = Arc::new(Host(answer(published), AtomicUsize::new(0)));
        tokio::spawn(openkeri_net::serve(listener, host.clone(), Some(tls())));
        (did, host)
    }
    let serving = |stream_type: &'static str| {
        move |p: Published| {
            move |r: &Request| match r.path.ends_with("/did.json") {
                true => file(DOCUMENT_TYPE, &p.did_json),
                false => file(stream_type, &p.keri_cesr),
            }
        }
    };
    let resolver = trusting();

    // The stream with the media type of the method resolves, in any case and with a parameter.
    for media_type in [
        "application/cesr",
        "Application/CESR",
        "application/cesr; charset=utf-8",
    ] {
        let (did, _) = at(1, serving(media_type)).await;
        assert!(
            resolver.resolve(did.as_str()).await.document.is_some(),
            "{media_type}"
        );
    }
    // With another it does not.
    for media_type in [
        "application/octet-stream",
        "text/plain",
        "application/json",
        "application/cesr+json",
        "",
    ] {
        let (did, _) = at(1, serving(media_type)).await;
        fails(
            &resolver,
            did.as_str(),
            Fault::InvalidDidDocument,
            "a KERI event stream has application/cesr",
        )
        .await;
    }

    // A redirect is not followed, though the place it names has the files.
    let (elsewhere, _) = at(1, serving("application/cesr")).await;
    let to = elsewhere.document_url();
    let (did, host) = at(1, move |_| {
        let to = to.clone();
        move |_: &Request| {
            let mut answer = Response::status(302);
            answer.headers.push(("Location".into(), to.clone()));
            answer
        }
    })
    .await;
    fails(
        &resolver,
        did.as_str(),
        Fault::NotFound,
        "a redirect is not followed",
    )
    .await;
    assert_eq!(host.1.load(Ordering::SeqCst), 2);

    // A status that is not 200, with the file as its body.
    for status in [201, 203, 206, 404, 500] {
        let (did, _) = at(1, move |p: Published| {
            move |r: &Request| {
                let mut answer = serving("application/cesr")(p.clone())(r);
                answer.status = status;
                answer
            }
        })
        .await;
        fails(
            &resolver,
            did.as_str(),
            Fault::NotFound,
            &format!("the status {status}"),
        )
        .await;
    }

    // A file with no body.
    let (did, _) = at(1, |p: Published| {
        move |r: &Request| match r.path.ends_with("/did.json") {
            true => file(DOCUMENT_TYPE, b""),
            false => file("application/cesr", &p.keri_cesr),
        }
    })
    .await;
    fails(&resolver, did.as_str(), Fault::NotFound, "no body").await;

    // The files of another identifier, or of another port: the host cannot pass them off.
    let (theirs_json, theirs_cesr) = (did_json.clone(), keri_cesr.clone());
    let (did, _) = at(1, move |p: Published| {
        let theirs = theirs_json.clone();
        move |r: &Request| match r.path.ends_with("/did.json") {
            true => file(DOCUMENT_TYPE, &theirs),
            false => file("application/cesr", &p.keri_cesr),
        }
    })
    .await;
    fails(&resolver, did.as_str(), Fault::InvalidDidDocument, "").await;
    let (did, _) = at(1, move |_| {
        let (json, cesr) = (did_json.clone(), theirs_cesr.clone());
        move |r: &Request| match r.path.ends_with("/did.json") {
            true => file(DOCUMENT_TYPE, &json),
            false => file("application/cesr", &cesr),
        }
    })
    .await;
    fails(
        &resolver,
        did.as_str(),
        Fault::InvalidDidDocument,
        "designated aliases",
    )
    .await;
}

#[tokio::test]
async fn a_site_answers_a_get_for_a_file_it_holds_and_nothing_else() {
    let site = Site::new();
    let (did, published) = files(1, 443, &[]);
    site.publish(&did, &published);
    let get = |path: &str| site.request(Request::get(path));
    let document = get(&format!("/{}/did.json", did.aid()));
    assert_eq!(document.status, 200);
    assert_eq!(document.body, published.did_json);
    assert_eq!(document.header("content-type"), Some("application/json"));
    assert_eq!(document.header("access-control-allow-origin"), Some("*"));
    let stream = get(&format!("/{}/keri.cesr?x=1", did.aid()));
    assert_eq!((stream.status, &stream.body), (200, &published.keri_cesr));
    assert_eq!(stream.header("content-type"), Some("application/cesr"));
    for path in [
        "/".to_string(),
        "/did.json".to_string(),
        format!("/{}", did.aid()),
        format!("/{}/", did.aid()),
        format!("/{}/did.json/", did.aid()),
        format!("//{}/did.json", did.aid()),
        format!("/x/../{}/did.json", did.aid()),
        format!("/{}/DID.JSON", did.aid()),
    ] {
        assert_eq!(get(&path).status, 404, "{path}");
    }
    for method in ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"] {
        let mut request = Request::get(&format!("/{}/did.json", did.aid()));
        request.method = method.into();
        let answer = site.request(request);
        assert_eq!(
            (answer.status, answer.header("allow")),
            (405, Some("GET")),
            "{method}"
        );
        assert!(answer.body.is_empty());
    }
    // Published again, the new files take the place of the old.
    let (_, other) = files(2, 443, &[]);
    site.publish(&did, &other);
    assert_eq!(
        get(&format!("/{}/did.json", did.aid())).body,
        other.did_json
    );
    assert_eq!(site.paths().len(), 2);
}

/// The host may be an IP address, where the certificate names the address. A name that the
/// certificate does not have is not asked, though the same server answers there.
#[tokio::test]
async fn the_certificate_names_the_host_of_the_identifier() {
    let (site, port) = site().await;
    // The test certificate names localhost and 127.0.0.1.
    let (by_address, published) = files_at("127.0.0.1", 1, port, &[]);
    site.publish(&by_address, &published);
    let resolution = trusting().resolve(by_address.as_str()).await;
    assert_eq!(
        resolution.document.as_ref(),
        Some(&published.derived.document)
    );
    // `localhost.localdomain` is not in it. Whether the name leads to this machine or to
    // none, no file is fetched.
    let (other, published) = files_at("localhost.localdomain", 1, port, &[]);
    site.publish(&other, &published);
    let resolution = trusting().resolve(other.as_str()).await;
    assert_eq!(
        resolution.fault(),
        Some(Fault::NotFound),
        "{:?}",
        resolution.error
    );
}
