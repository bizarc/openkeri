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
    let did = Did::new(host, Some(port), path, &aid_of(n)).unwrap();
    let published = files_of(n, std::slice::from_ref(&did), &[]).remove(0);
    (did, published)
}

fn keys(n: u8) -> (Signer, Event) {
    let key = Signer::from_seed(&[n; 32], true);
    let next = Signer::from_seed(&[n + 100; 32], true);
    let terms = Inception::single(&key.public_key(), &key_digest(&next.public_key()));
    let icp = incept(&terms).unwrap();
    (key, icp)
}

/// The KERI identifier of the key `n`.
fn aid_of(n: u8) -> String {
    keys(n).1.pre().to_string()
}

/// The two files of each of `ids`, which are locations of the identifier with the key `n` and
/// are designated together. `more` is the events after the designation: one for each, with a
/// seal where it is true, so two histories can differ.
fn files_of(n: u8, ids: &[Did], more: &[bool]) -> Vec<Published> {
    let (key, icp) = keys(n);
    let sign = |log: &mut Log, event: &Event| {
        let message = Message::new(event.clone(), vec![key.sign_indexed(&event.raw, 0)]);
        log.process(message).unwrap();
    };
    let mut log = Log::new();
    sign(&mut log, &icp);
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
    let designated: Vec<String> = ids
        .iter()
        .flat_map(|did| [did.to_string(), did.web()])
        .collect();
    let credential = aliases::designate(icp.pre(), vcp.pre(), &designated, DT).unwrap();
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
    let mut prior = ixn2.said().to_string();
    for (at, sealed) in more.iter().enumerate() {
        let data = match sealed {
            true => vec![seal(icp.pre(), 0, icp.said())],
            false => vec![],
        };
        let ixn = interact(icp.pre(), 3 + at as u128, &prior, data).unwrap();
        sign(&mut log, &ixn);
        prior = ixn.said().to_string();
    }
    let endpoints = Endpoints::new();
    let credentials = [credential];
    let controller = Controller {
        log: &log,
        endpoints: &endpoints,
        registries: &registries,
        credentials: &credentials,
        delegator_oobi: None,
    };
    ids.iter()
        .map(|did| publish(did, &controller).unwrap())
        .collect()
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
    let asked = format!("{did}?transformKeys=JsonWebKey2020");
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

    // A redirect that is not from one location of the identifier to another is not followed,
    // though the place it names has files: the stream of the same identifier, the document
    // of another identifier, a place without HTTPS, and a place that is no URL.
    let (elsewhere, _) = at(1, serving("application/cesr")).await;
    let (another, _) = at(2, serving("application/cesr")).await;
    for to in [
        elsewhere.stream_url(),
        another.document_url(),
        elsewhere.document_url().replace("https://", "http://"),
        "did.json".to_string(),
        format!("//localhost/{}/did.json", elsewhere.aid()),
    ] {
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
            "and this is not one",
        )
        .await;
        assert_eq!(host.1.load(Ordering::SeqCst), 2);
    }
    // A redirect of the stream alone, beside a document that is served.
    let (did, _) = at(1, move |p: Published| {
        move |r: &Request| match r.path.ends_with("/did.json") {
            true => file(DOCUMENT_TYPE, &p.did_json),
            false => {
                let mut answer = Response::status(308);
                answer
                    .headers
                    .push(("Location".into(), "/keri.cesr".into()));
                answer
            }
        }
    })
    .await;
    fails(
        &resolver,
        did.as_str(),
        Fault::NotFound,
        "keri.cesr redirects to /keri.cesr",
    )
    .await;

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

/// An identifier that moved: its old location redirects to its new one, and the resolution is
/// of the new identifier, which the result names.
#[tokio::test]
async fn an_identifier_that_moved_is_followed_to_its_new_location() {
    let (site, port) = site().await;
    let at = |path: &[&str]| Did::new("localhost", Some(port), path, &aid_of(4)).unwrap();
    let (old, new) = (at(&["old"]), at(&["new"]));
    // The designation has the new location alone.
    let published = files_of(4, std::slice::from_ref(&new), &[]).remove(0);
    site.publish(&new, &published);
    site.redirect(&old, &new).unwrap();
    let resolver = trusting();
    let direct = resolver.resolve(new.as_str()).await;
    assert_eq!(
        (direct.error.clone(), direct.redirect.clone()),
        (None, None)
    );
    let resolution = resolver.resolve(old.as_str()).await;
    assert_eq!(resolution.error, None);
    assert_eq!(resolution.redirect.as_deref(), Some(new.as_str()));
    assert_eq!(resolution.document, direct.document);
    assert_eq!(resolution.document.as_ref().unwrap()["id"], new.as_str());
    assert_eq!(
        resolution.to_json()["didResolutionMetadata"]["redirect"],
        new.as_str()
    );
    // The parameters go with it.
    let asked = format!("{old}?versionId=2&transformKeys=CesrKey");
    let resolution = resolver.resolve(&asked).await;
    assert_eq!(resolution.error, None);
    let document = resolution.document.unwrap();
    assert_eq!(document["verificationMethod"][0]["type"], "CesrKey");
    assert_eq!(resolution.metadata.unwrap().version, 2);
    // A version the stream does not have fails as it does at the new location.
    fails(
        &resolver,
        &format!("{old}?versionId=9"),
        Fault::NotFound,
        "has no event 9",
    )
    .await;

    // A site moves an identifier to another location of the same identifier only.
    let stranger = Did::new("localhost", Some(port), &["new"], &aid_of(5)).unwrap();
    assert!(site.redirect(&old, &stranger).is_err());
    assert!(site.redirect(&old, &old).is_err());

    // A chain: three redirects are followed, and a fourth is not. The Location is a path.
    let hops = |n: usize| -> Vec<Did> { (0..n).map(|i| at(&[&format!("hop{i}")])).collect() };
    for (count, followed) in [(3, true), (4, false)] {
        let chain = hops(count);
        let (site, port) = self::site().await;
        let here =
            |did: &Did| Did::new("localhost", Some(port), &[&did.path()[0]], did.aid()).unwrap();
        let last = here(&at(&["new"]));
        let published = files_of(4, std::slice::from_ref(&last), &[]).remove(0);
        site.publish(&last, &published);
        let mut next = last.clone();
        for did in chain.iter().rev() {
            let did = here(did);
            site.redirect(&did, &next).unwrap();
            next = did;
        }
        let resolution = resolver.resolve(next.as_str()).await;
        match followed {
            true => {
                assert_eq!(resolution.error, None);
                assert_eq!(resolution.redirect.as_deref(), Some(last.as_str()));
            }
            false => {
                let (fault, detail) = resolution.error.unwrap();
                assert_eq!(fault, Fault::NotFound);
                assert!(detail.contains("at most three times"), "{detail}");
            }
        }
    }

    // A Location that is a path is read at the host that answered.
    let to = format!("/new/{}/did.json", new.aid());
    let files = published.clone();
    let (_, port) = host(move |r: &Request| {
        if r.path.starts_with("/new/") {
            return match r.path.ends_with("/did.json") {
                true => file(DOCUMENT_TYPE, &files.did_json),
                false => file("application/cesr", &files.keri_cesr),
            };
        }
        let mut answer = Response::status(301);
        answer.headers.push(("Location".into(), to.clone()));
        answer
    })
    .await;
    // The files name the first site's port, so the new location does not resolve here: the
    // redirect was followed to it, and the failure is the one of its own files.
    let old = Did::new("localhost", Some(port), &["old"], &aid_of(4)).unwrap();
    let resolution = resolver.resolve(old.as_str()).await;
    let (fault, detail) = resolution.error.clone().unwrap();
    assert_eq!(fault, Fault::InvalidDidDocument, "{detail}");
    assert_eq!(
        resolution.redirect.unwrap(),
        format!("did:webs:localhost%3A{port}:new:{}", aid_of(4))
    );
}

/// The streams of the other locations of an identifier are fetched and held to the one
/// resolved: the smaller is a prefix of the larger, and two that diverge make both invalid.
#[tokio::test]
async fn the_streams_of_the_other_locations_of_an_identifier_must_agree() {
    let (site, port) = site().await;
    let at = |path: &[&str]| Did::new("localhost", Some(port), path, &aid_of(6)).unwrap();
    let ids = [at(&["a"]), at(&["b"])];
    let (a, b) = (&ids[0], &ids[1]);
    let publish = |more: &[bool]| files_of(6, &ids, more);
    let resolver = trusting();

    let same = publish(&[]);
    site.publish(a, &same[0]);
    site.publish(b, &same[1]);
    let resolution = resolver.resolve(a.as_str()).await;
    assert_eq!(resolution.error, None);
    assert_eq!(resolution.metadata.unwrap().equivalent, vec![b.to_string()]);

    // The other location is ahead by an event, then this one is: a prefix either way.
    let longer = publish(&[false]);
    site.publish(b, &longer[1]);
    assert_eq!(resolver.resolve(a.as_str()).await.error, None);
    assert_eq!(resolver.resolve(b.as_str()).await.error, None);

    // This location has another event at that sequence number: a fork, at either address.
    let forked = publish(&[true]);
    site.publish(a, &forked[0]);
    for did in [a, b] {
        fails(
            &resolver,
            did.as_str(),
            Fault::InvalidDidDocument,
            "diverge at sequence number 3",
        )
        .await;
    }
    // A resolver that does not fetch the other locations does not see it.
    let alone = trusting().without_equivalents();
    assert_eq!(alone.resolve(a.as_str()).await.error, None);

    // The other location is gone, or serves what is no stream: nothing to hold this one to.
    site.withdraw(b);
    assert_eq!(resolver.resolve(a.as_str()).await.error, None);
    site.publish(
        b,
        &Published {
            keri_cesr: b"not a stream".to_vec(),
            ..longer[1].clone()
        },
    );
    assert_eq!(resolver.resolve(a.as_str()).await.error, None);
}

/// A key state notice that a watcher gave of another history of the identifier is a fork.
#[tokio::test]
async fn a_watchers_notice_is_held_to_the_stream() {
    use openkeri::notice::Notice;
    let (site, port) = site().await;
    let (did, published) = files(7, port, &[]);
    site.publish(&did, &published);
    let read = openkeri_webs::stream::read(&published.keri_cesr, did.aid(), None).unwrap();
    let notice = Notice::of(&read.log.kel(did.aid()).unwrap(), DT).unwrap();
    let resolver = trusting();
    let resolution = resolver
        .resolve_watched(did.as_str(), std::slice::from_ref(&notice))
        .await;
    assert_eq!(resolution.error, None);
    assert_eq!(resolution, resolver.resolve(did.as_str()).await);
    let other = Notice {
        said: notice.prior.clone(),
        ..notice
    };
    let resolution = resolver.resolve_watched(did.as_str(), &[other]).await;
    let (fault, detail) = resolution.error.unwrap();
    assert_eq!(fault, Fault::InvalidDidDocument);
    assert!(
        detail.contains("a watcher holds another event at sequence number 2"),
        "{detail}"
    );
}
