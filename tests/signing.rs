//! A party's key held elsewhere ([`openkeri::keys::Sign`]): one that does not sign, or gives
//! what is not its signature. Nothing goes out unsigned, nothing that was first seen is lost,
//! and what was asked is answered when it is asked again.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, seal, Event, Inception, Message};
use openkeri::group::Gathering;
use openkeri::http::{self, Request, Response};
use openkeri::kel::Log;
use openkeri::keys::{self, key_digest, Algorithm, Sign, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::tel;
use openkeri::watch::Watcher;
use openkeri::witness::Witness;
use openkeri::Result;

const NOW: &str = "2026-12-23T10:00:00.000000+00:00";

const SIGNS: u8 = 0;
const FAILS: u8 = 1;
/// Gives a signature by another key.
const LIES: u8 = 2;

/// A key behind a service that can be out of reach.
struct Remote {
    signer: Signer,
    does: AtomicU8,
}

impl Remote {
    fn new(signer: Signer) -> Arc<Self> {
        Arc::new(Self {
            signer,
            does: AtomicU8::new(SIGNS),
        })
    }
    fn now(&self, does: u8) {
        self.does.store(does, Ordering::Relaxed);
    }
}

impl Sign for Remote {
    fn public_key(&self) -> String {
        self.signer.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self.does.load(Ordering::Relaxed) {
            SIGNS => Ok(self.signer.sign(message)),
            LIES => Ok(signer(99).sign(message)),
            _ => Err(openkeri::Error("the key service timed out".into())),
        }
    }
    #[cfg(feature = "x25519")]
    fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        match self.does.load(Ordering::Relaxed) {
            SIGNS => self.signer.decrypt(cipher),
            _ => Err(openkeri::Error("the key service timed out".into())),
        }
    }
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn own_key() -> Signer {
    Signer::from_seed(&[101; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn inception(witness: &str) -> Event {
    incept(&Inception {
        witnesses: vec![witness.into()],
        witness_threshold: 1u64.into(),
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap()
}

struct Host {
    key: Arc<Remote>,
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new() -> Self {
        let key = Remote::new(own_key());
        Self {
            witness: Witness::new(key.clone()).unwrap(),
            key,
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        }
    }
    fn ask(&mut self, request: &Request) -> Response {
        let (endpoints, mailbox) = (&mut self.endpoints, &mut self.mailbox);
        http::witness(&mut self.witness, endpoints, mailbox, request, NOW)
    }
}

/// The receipt in an answer verifies as the witness's.
fn receipted(response: &Response, event: &Event) {
    assert_eq!(response.status, 200, "{}", response.reason());
    let receipt = http::messages(response).unwrap().remove(0);
    let signature = receipt
        .witness_signatures
        .first()
        .map(|s| s.raw.clone())
        .unwrap_or_else(|| receipt.receipts[0].1.clone());
    assert!(keys::verify(&own_key().public_key(), &event.raw, &signature).unwrap());
}

#[test]
fn a_witness_whose_key_does_not_sign_says_so_and_receipts_the_event_later() {
    for does in [FAILS, LIES] {
        let mut host = Host::new();
        let icp = inception(host.witness.pre());
        let first = signed(icp.clone(), &signer(1));
        let post = http::post(&first, None, "/receipts").unwrap();
        host.key.now(does);
        let refusal = host.ask(&post);
        assert_eq!(refusal.status, 503);
        let words = ["did not sign: the key service timed out", "does not verify"];
        let words = words[usize::from(does == LIES)];
        assert!(refusal.reason().contains(words), "{}", refusal.reason());

        // What the sender did wrong is still the sender's.
        let mut forged = first.clone();
        forged.signatures = vec![signer(9).sign_indexed(&icp.raw, 0)];
        let forged = http::post(&forged, None, "/receipts").unwrap();
        assert_ne!(Host::new().ask(&forged).status, 503);

        // The event is held as the first seen, and gets its receipt when it is sent again.
        assert!(host.witness.log.kel(icp.pre()).is_some());
        host.key.now(SIGNS);
        receipted(&host.ask(&post), &icp);

        // Of the next place, the version seen while the key was away stays the only one signed.
        let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
        let other = interact(icp.pre(), 1, icp.said(), vec![seal("EOther", 0, "EOther")]).unwrap();
        let [ixn_post, other] = [ixn.clone(), other]
            .map(|event| http::post(&signed(event, &signer(1)), None, "/receipts").unwrap());
        host.key.now(does);
        assert_eq!(host.ask(&ixn_post).status, 503);
        host.key.now(SIGNS);
        assert_eq!(host.ask(&other).status, 409);
        receipted(&host.ask(&ixn_post), &ixn);
    }
}

#[test]
fn an_event_posted_as_keripy_posts_it_is_answered_the_same_way() {
    let mut host = Host::new();
    let icp = inception(host.witness.pre());
    let post = http::post(&signed(icp.clone(), &signer(1)), None, "/").unwrap();
    host.key.now(FAILS);
    assert_eq!(host.ask(&post).status, 503);
    host.key.now(SIGNS);
    assert!(host.ask(&post).status < 300);
    let held = host.witness.log.kel(icp.pre());
    assert!(held.is_some());

    // So is a query whose answer the witness signs.
    let query = http::state_query(icp.pre(), host.witness.pre(), NOW).unwrap();
    let asker = Signer::from_seed(&[7; 32], false);
    let mut message = Message::new(query.clone(), vec![]);
    message
        .receipts
        .push((asker.public_key(), asker.sign(&query.raw)));
    let ask = http::post(&message, None, "/").unwrap();
    host.key.now(FAILS);
    assert_eq!(host.ask(&ask).status, 503);
    host.key.now(SIGNS);
    let answer = host.ask(&ask);
    assert!(answer.status < 300, "{}", answer.reason());
}

#[test]
fn a_direct_connection_gets_nothing_back_until_the_key_signs() {
    let mut host = Host::new();
    let icp = inception(host.witness.pre());
    let bytes = signed(icp, &signer(1)).encode_bytes().unwrap();
    let send = |host: &mut Host| {
        let (endpoints, mailbox) = (&mut host.endpoints, &mut host.mailbox);
        http::witness_stream(&mut host.witness, endpoints, mailbox, &bytes, NOW)
    };
    host.key.now(FAILS);
    assert!(send(&mut host).is_empty());
    host.key.now(SIGNS);
    assert!(!send(&mut host).is_empty());
}

#[test]
fn a_backer_signs_a_registry_event_later() {
    let mut host = Host::new();
    let own = host.witness.pre().to_string();
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let nonce = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
    let vcp = tel::registry_incept_backed(icp.pre(), nonce, &[own], Some(1)).unwrap();
    let anchor = seal(vcp.pre(), 0, vcp.said());
    let ixn = interact(icp.pre(), 1, icp.said(), vec![anchor]).unwrap();
    let source = (1, ixn.said().to_string());
    for event in [icp, ixn] {
        host.witness.log.process(signed(event, &signer(1))).unwrap();
    }
    let mut message = Message::new(vcp.clone(), vec![]);
    message.seal_source = Some(source);

    host.key.now(FAILS);
    let error = host.witness.back_registry(message.clone()).unwrap_err();
    assert!(error.0.contains("did not sign"), "{error}");
    let post = http::post(&message, None, "/").unwrap();
    assert_eq!(host.ask(&post).status, 503);
    host.key.now(SIGNS);
    let (_, backed) = host.witness.back_registry(message).unwrap();
    assert_eq!(backed.unwrap().witness_signatures.len(), 1);
}

/// A code the witness's key cannot check is neither right nor wrong: the controller is not told
/// that its code is bad.
#[cfg(feature = "codes")]
#[test]
fn a_code_that_cannot_be_checked_is_not_a_wrong_code() {
    const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let mut host = Host::new();
    let own = host.witness.pre().to_string();
    let icp = inception(&own);
    let codes = &mut host.witness.codes;
    codes.require(true);
    codes.admit(icp.pre(), NOW);
    let keys = [signer(1).public_key()];
    codes.issue(&own, icp.pre(), &keys, Some(SECRET)).unwrap();
    let mut post = http::post(&signed(icp.clone(), &signer(1)), None, "/receipts").unwrap();
    let code = openkeri::codes::authorization(SECRET, NOW).unwrap();
    post.headers.push(("Authorization".into(), code));
    host.key.now(FAILS);
    let refusal = host.ask(&post);
    assert_eq!(refusal.status, 503, "{}", refusal.reason());
    host.key.now(SIGNS);
    receipted(&host.ask(&post), &icp);
}

#[test]
fn a_watchers_receipt_and_a_members_signature_may_fail() {
    let icp = inception(&own_key().public_key());
    let key = Remote::new(own_key());
    let mut watcher = Watcher::new().keyed(key.clone()).unwrap();
    let mut message = signed(icp.clone(), &signer(1));
    let receipt = own_key().sign_indexed(&icp.raw, 0);
    message.witness_signatures.push(receipt);
    watcher.see(message).unwrap();
    for does in [FAILS, LIES] {
        key.now(does);
        assert!(watcher.sign(b"reply").is_err());
        assert!(watcher.receipt(icp.pre(), 0).is_err());
    }
    key.now(SIGNS);
    assert!(watcher.sign(b"reply").unwrap().is_some());
    assert_eq!(watcher.receipt(icp.pre(), 0).unwrap().receipts.len(), 1);
    assert_eq!(Watcher::new().sign(b"reply").unwrap(), None);

    let member = Remote::new(signer(1));
    let mut gathering = Gathering::new(icp, &Log::new()).unwrap();
    for does in [FAILS, LIES] {
        member.now(does);
        assert!(gathering.sign(&member).is_err());
        assert!(!gathering.ready());
    }
    member.now(SIGNS);
    gathering.sign(&member).unwrap();
    assert!(gathering.ready());
}

#[test]
fn a_partys_own_key_cannot_rotate_wherever_it_is_held() {
    let rotates = || Remote::new(signer(1));
    assert!(Witness::new(rotates()).is_err());
    assert!(Watcher::new().keyed(rotates()).is_err());
    let boxed: Box<dyn Sign> = Box::new(own_key());
    assert_eq!(Witness::new(boxed).unwrap().pre(), own_key().public_key());
}

/// A key of any algorithm signs through the trait as it does itself.
#[test]
fn a_signature_is_written_under_its_keys_algorithm() {
    let key = own_key();
    let text = keys::signature_text(&key, &key.public_key(), b"answer").unwrap();
    assert_eq!(text, key.sign_qb64(b"answer"));
    let (algorithm, _) = Algorithm::of_key(&key.public_key()).unwrap();
    assert!(text.starts_with(algorithm.signature_code()));
}
