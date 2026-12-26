//! Messages over the wire between this crate and `tsp_sdk`, the reference implementation of
//! the protocol: `tsp_sdk` sends to this crate's receiver over TCP, TLS, HTTP and HTTPS, and
//! this crate sends to `tsp_sdk`'s receiver over TCP and TLS.
//!
//! The test is ignored unless CI gives it `tsp_sdk`'s side: `tools/tsp/wire.rs` built in a
//! checkout of `tsp_sdk` (`.github/workflows/ci.yml`, job `tsp`). `OPENKERI_TSP_WIRE` names
//! the built program and `OPENKERI_TSP_SDK` the checkout, whose test certificate both sides
//! use for TLS.
//!
//! Not exchanged, for want of another side in `tsp_sdk` itself: this crate's `POST` and its
//! subscription to events. `tsp_sdk` has a client for each and no server; the server is in
//! its example programs.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use openkeri_tsp_net::rustls::pki_types::pem::PemObject;
use openkeri_tsp_net::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use openkeri_tsp_net::rustls::RootCertStore;
use openkeri_tsp_net::{Arrival, Transport};
use tokio::time::timeout;

/// The lengths of the messages each way: one byte, a few, more than one segment, a megabyte.
const LENGTHS: [usize; 5] = [1, 300, 70_000, 5, 1_048_576];

/// The message at `place` of `length` bytes: the same in `tools/tsp/wire.rs`.
fn message(place: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| (at * 7 + place * 13 + 1) as u8)
        .collect()
}

fn variable(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("{name} is set: see ci.yml")))
}

/// `tsp_sdk`'s side, with its test certificate in the variables it reads.
fn theirs(mode: &str, address: &str) -> Child {
    let test = variable("OPENKERI_TSP_SDK").join("examples/test");
    let mut command = Command::new(variable("OPENKERI_TSP_WIRE"));
    command.arg(mode).arg(address);
    command.args(LENGTHS.iter().map(usize::to_string));
    command
        .env("TSP_TLS_CERT", test.join("localhost.pem"))
        .env("TSP_TLS_KEY", test.join("localhost-key.pem"))
        .env("TSP_TLS_CA", test.join("root-ca.pem"))
        // Its HTTP client trusts the system's roots, which this names.
        .env("SSL_CERT_FILE", test.join("root-ca.pem"))
        .stdout(Stdio::piped());
    command.spawn().expect("tsp_sdk's side starts")
}

fn finished(mut child: Child, what: &str) {
    let status = child.wait().unwrap();
    assert!(status.success(), "tsp_sdk's side failed: {what}");
}

/// A transport that shows `tsp_sdk`'s test certificate and trusts its test authority.
fn transport() -> Transport {
    let test = variable("OPENKERI_TSP_SDK").join("examples/test");
    let mut roots = RootCertStore::empty();
    for root in CertificateDer::pem_file_iter(test.join("root-ca.pem")).unwrap() {
        roots.add(root.unwrap()).unwrap();
    }
    let chain: Vec<_> = CertificateDer::pem_file_iter(test.join("localhost.pem"))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(test.join("localhost-key.pem")).unwrap();
    Transport::with_roots(roots).identity(chain, key).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs tsp_sdk's side built: see the tsp job of ci.yml"]
async fn messages_cross_the_wire_between_this_crate_and_tsp_sdk() {
    let transport = transport();

    // tsp_sdk sends, and this crate receives.
    for scheme in ["tcp", "tls", "http", "https"] {
        let mut receiver = transport
            .receiver(&format!("{scheme}://127.0.0.1:0"))
            .await
            .unwrap();
        let port = receiver.local().unwrap().port();
        let path = if scheme.starts_with("http") {
            "/transport/did:peer:4zQmExample"
        } else {
            ""
        };
        let address = format!("{scheme}://localhost:{port}{path}");
        let child = theirs("send", &address);
        for (place, length) in LENGTHS.iter().enumerate() {
            let arrival = timeout(Duration::from_secs(60), receiver.next()).await;
            let Ok(Some(Arrival::Message {
                bytes, path: at, ..
            })) = arrival
            else {
                panic!("{scheme}: message {place} of tsp_sdk's did not arrive: {arrival:?}");
            };
            assert_eq!(bytes, message(place, *length), "{scheme}: message {place}");
            if scheme.starts_with("http") {
                assert_eq!(at.as_deref(), Some(path));
            }
        }
        finished(child, &address);
        println!(
            "this crate received {} messages of tsp_sdk's over {scheme}",
            LENGTHS.len()
        );
    }

    // This crate sends, and tsp_sdk receives.
    for scheme in ["tcp", "tls"] {
        // A port that is free now: tsp_sdk listens at the address it is given.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let mut child = theirs("receive", &format!("{scheme}://127.0.0.1:{port}"));
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "listening", "{scheme}");
        let address = format!("{scheme}://localhost:{port}");
        let mut sender = transport.sender(&address).await.unwrap();
        for (place, length) in LENGTHS.iter().enumerate() {
            sender.send(&message(place, *length)).await.unwrap();
        }
        // tsp_sdk's side ends well only if each message is the one sent, in order.
        finished(child, &address);
        sender.teardown().await;
        println!(
            "tsp_sdk received {} messages of this crate's over {scheme}",
            LENGTHS.len()
        );
    }
}
