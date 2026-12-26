//! The protocol over the transports: two endpoints form a relationship and exchange a
//! message, each sending to the address the other's identifier resolves to.

use std::time::Duration;

use openkeri::keys::Signer;
use openkeri::{cesr, cipher};
use openkeri_tsp::{peer, Event, Keys, Memory, Message, Receiver, Sender, Suite, Table, Vid};
use openkeri_tsp_net::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use openkeri_tsp_net::rustls::RootCertStore;
use openkeri_tsp_net::{Arrival, Transport};
use tokio::time::timeout;

const CERTIFICATE: &[u8] = include_bytes!("data/localhost.cert.der");
const KEY: &[u8] = include_bytes!("data/localhost.key.der");

/// An endpoint: a `did:peer:4` whose document names the address it receives at.
struct End {
    keys: Keys,
    long: String,
    private: String,
    table: Table<Memory>,
    arrivals: openkeri_tsp_net::Receiver,
}

async fn end(n: u8, transport: &Transport, scheme: &str) -> End {
    let arrivals = transport
        .receiver(&format!("{scheme}://127.0.0.1:0"))
        .await
        .unwrap();
    let port = arrivals.local().unwrap().port();
    let path = if scheme.starts_with("http") {
        "/tsp"
    } else {
        ""
    };
    let address = format!("{scheme}://localhost:{port}{path}");
    let signer = Signer::from_seed(&[n; 32], true);
    let encryption = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    let long = peer::long_form(&signer.public_key(), &encryption, &address).unwrap();
    let seed = cesr::encode("A", &[n; 32]).unwrap();
    End {
        keys: peer::resolve(&long).unwrap(),
        long,
        private: cipher::private_from_seed(&seed).unwrap().to_string(),
        table: Table::default(),
        arrivals,
    }
}

impl End {
    /// Takes the next message that arrives: the sender's keys are resolved from the
    /// message itself where it introduces a long form, and are `known` otherwise.
    async fn take(&mut self, known: &Keys) -> Event {
        let arrival = timeout(Duration::from_secs(10), self.arrivals.next()).await;
        let Some(Arrival::Message { bytes, .. }) = arrival.unwrap() else {
            panic!("a message arrives");
        };
        let message = Message::parse(&bytes).unwrap();
        let sender = match peer::resolve(message.sender().as_str()) {
            Ok(introduced) => introduced,
            Err(_) => known.clone(),
        };
        let local = Receiver {
            keys: &self.keys,
            private: &self.private,
        };
        self.table.receive(&message, &sender, &local).unwrap()
    }
}

#[tokio::test]
async fn a_relationship_is_formed_and_used_over_tcp_one_way_and_https_the_other() {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(CERTIFICATE.to_vec()))
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()));
    let transport = Transport::with_roots(roots)
        .identity(vec![CertificateDer::from(CERTIFICATE.to_vec())], key)
        .unwrap();
    // Alice receives over TCP and Bob over HTTPS.
    let mut alice = end(1, &transport, "tcp").await;
    let mut bob = end(2, &transport, "https").await;

    let (alice_signer, bob_signer) = (
        Signer::from_seed(&[1; 32], true),
        Signer::from_seed(&[2; 32], true),
    );
    let (alice_keys, bob_keys) = (alice.keys.clone(), bob.keys.clone());

    // Each sends to the address the other's identifier resolves to.
    let mut to_bob = transport
        .sender(&peer::endpoint(&bob.long).unwrap())
        .await
        .unwrap();
    let mut to_alice = transport
        .sender(&peer::endpoint(&alice.long).unwrap())
        .await
        .unwrap();

    // Alice's invite introduces her by her long form, and Bob resolves her from it.
    let alice_signers = [(0, &alice_signer)];
    let introduced = Keys {
        vid: Vid::new(&alice.long).unwrap(),
        ..alice_keys.clone()
    };
    let from_alice = Sender {
        keys: &introduced,
        signers: &alice_signers,
    };
    let invite = alice
        .table
        .invite(&from_alice, &bob_keys, &[3; 16], 0, Suite::Hpke, &[4; 32])
        .unwrap();
    to_bob.send(&invite).await.unwrap();
    assert!(matches!(bob.take(&alice_keys).await, Event::Invited { .. }));

    let bob_signers = [(0, &bob_signer)];
    let from_bob = Sender {
        keys: &bob_keys,
        signers: &bob_signers,
    };
    let accept = bob
        .table
        .accept(&from_bob, &alice_keys, 0, Suite::Hpke, &[5; 32])
        .unwrap();
    to_alice.send(&accept).await.unwrap();
    assert!(matches!(
        alice.take(&bob_keys).await,
        Event::Accepted { .. }
    ));

    // A message each way under the relationship.
    let from_alice = Sender {
        keys: &alice_keys,
        signers: &alice_signers,
    };
    let hello = alice
        .table
        .seal(
            &from_alice,
            &bob_keys,
            b"over HTTPS",
            9,
            Suite::Hpke,
            &[6; 32],
        )
        .unwrap();
    to_bob.send(&hello).await.unwrap();
    let event = bob.take(&alice_keys).await;
    assert_eq!(event, Event::Application(b"over HTTPS".to_vec().into()));
    let back = bob
        .table
        .seal(
            &from_bob,
            &alice_keys,
            b"over TCP",
            0,
            Suite::SealedBox,
            &[7; 32],
        )
        .unwrap();
    to_alice.send(&back).await.unwrap();
    let event = alice.take(&bob_keys).await;
    assert_eq!(event, Event::Application(b"over TCP".to_vec().into()));
}
