//! Identifiers and endpoint replies for the tests.
#![allow(dead_code)]

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, rotate, Event, Format, Inception, Message, Rotation};
use openkeri::kel::{KeyState, Log, Outcome};
use openkeri::keys::{key_digest, Algorithm, Signer};
use openkeri::routed::Heading;
use openkeri::threshold::Threshold;
use openkeri_webs::Did;
use serde_json::{json, Value};

pub const T0: &str = "2026-12-25T10:00:00.000000+00:00";
pub const T1: &str = "2026-12-25T11:00:00.000000+00:00";

pub fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A witness's key: one that cannot rotate, and is its own identifier.
pub fn witness(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], false)
}

pub fn signer_of(algorithm: Algorithm, n: u8) -> Signer {
    let seed = match algorithm {
        Algorithm::Ed448 => vec![n; 57],
        _ => vec![n; 32],
    };
    Signer::new(algorithm, &seed, true).unwrap()
}

pub fn threshold(value: Value) -> Threshold {
    Threshold::from_json(&value).unwrap()
}

pub fn accept(log: &mut Log, event: &Event, by: &[&Signer]) {
    let signatures = by
        .iter()
        .enumerate()
        .map(|(i, key)| key.sign_indexed(&event.raw, i as u32))
        .collect();
    let message = Message::new(event.clone(), signatures);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
}

/// An identifier in a log of its own, with the keys that sign for it now and next.
pub struct Subject {
    pub log: Log,
    pub pre: String,
    pub said: String,
    pub now: Vec<Signer>,
    pub next: Vec<Signer>,
}

/// An identifier with `now` keys under `threshold`, and no witnesses.
pub fn subject(now: Vec<Signer>, threshold_: Threshold) -> Subject {
    let next: Vec<Signer> = (0..now.len()).map(|i| signer(100 + i as u8)).collect();
    let mut terms = Inception::single(&now[0].public_key(), &key_digest(&next[0].public_key()));
    for (key, after) in now.iter().zip(&next).skip(1) {
        terms.keys.push(key.public_key());
        terms.next.push(key_digest(&after.public_key()));
    }
    terms.next_threshold = threshold_.clone();
    terms.threshold = threshold_;
    terms.self_addressing = true;
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    accept(&mut log, &icp, &now.iter().collect::<Vec<_>>());
    Subject {
        log,
        pre: icp.pre().to_string(),
        said: icp.said().to_string(),
        now,
        next,
    }
}

/// One Ed25519 key, threshold one.
pub fn single() -> Subject {
    subject(vec![signer(1)], Threshold::Simple(1))
}

impl Subject {
    pub fn did(&self) -> Did {
        Did::new("example.com", None, &[], &self.pre).unwrap()
    }

    pub fn state(&self) -> KeyState {
        self.log.kel(&self.pre).unwrap().state().unwrap().clone()
    }

    /// Rotates to the next keys. With `abandon`, no key can follow them.
    pub fn rotate(&mut self, abandon: bool) {
        let state = self.state();
        let after: Vec<Signer> = (0..self.next.len())
            .map(|i| signer(150 + state.sn as u8 * 10 + i as u8))
            .collect();
        let mut terms = Rotation {
            pre: self.pre.clone(),
            sn: state.sn + 1,
            prior: state.said.clone(),
            keys: self.next.iter().map(Signer::public_key).collect(),
            threshold: state.next_threshold.clone(),
            next: after.iter().map(|k| key_digest(&k.public_key())).collect(),
            next_threshold: state.next_threshold.clone(),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        };
        if abandon {
            terms.next.clear();
            terms.next_threshold = Threshold::Simple(0);
        }
        let rot = rotate(&terms).unwrap();
        let by: Vec<&Signer> = self.next.iter().collect();
        accept(&mut self.log, &rot, &by);
        self.now = std::mem::replace(&mut self.next, after);
    }

    /// The aliases of the identifier at `example.com`: its `did:web` and its `did:webs`.
    pub fn aliases(&self) -> Vec<String> {
        let did = self.did();
        vec![did.web(), did.to_string()]
    }
}

/// A URL that `by`, a key that is its own identifier, signs for.
pub fn location(
    endpoints: &mut Endpoints,
    log: &Log,
    by: &Signer,
    scheme: &str,
    url: &str,
    dt: &str,
) {
    let eid = by.public_key();
    let heading = Heading {
        sender: &eid,
        dt,
        route: "",
    };
    let reply = Endpoints::location_reply(heading, &eid, scheme, url, Format::V1).unwrap();
    let mut message = Message::new(reply.clone(), vec![]);
    message.receipts.push((eid.clone(), by.sign(&reply.raw)));
    endpoints.process(&message, log).unwrap();
}

/// A reply by which the subject lets `eid` act in `role`, or no longer.
pub fn role(
    endpoints: &mut Endpoints,
    subject: &Subject,
    role: &str,
    eid: &str,
    allow: bool,
    dt: &str,
) {
    let heading = Heading {
        sender: &subject.pre,
        dt,
        route: "",
    };
    let reply = Endpoints::role_reply(heading, &subject.pre, role, eid, allow, Format::V1).unwrap();
    let mut message = Message::new(reply.clone(), vec![]);
    let signatures = subject
        .now
        .iter()
        .enumerate()
        .map(|(i, key)| key.sign_indexed(&reply.raw, i as u32))
        .collect();
    let kel = subject.log.kel(&subject.pre).unwrap();
    let last = kel.last_establishment().unwrap().unwrap();
    message.endorse(
        subject.pre.clone(),
        Some((last.sn().unwrap(), last.said().to_string())),
        signatures,
    );
    endpoints.process(&message, &subject.log).unwrap();
}

pub fn jwk_ed25519(key: &str, x: &str) -> Value {
    json!({ "kid": key, "kty": "OKP", "crv": "Ed25519", "x": x })
}

/// A delegated identifier and its delegator, in one log: the delegator anchors the delegated
/// inception in an interaction event.
pub fn delegated() -> (Subject, String) {
    use openkeri::event::{interact, seal};
    let mut delegator = single();
    let now = signer(31);
    let next = signer(32);
    let mut terms = Inception::single(&now.public_key(), &key_digest(&next.public_key()));
    terms.delegator = Some(delegator.pre.clone());
    let dip = incept(&terms).unwrap();
    let ixn = interact(
        &delegator.pre,
        1,
        &delegator.said,
        vec![seal(dip.pre(), 0, dip.said())],
    )
    .unwrap();
    let by: Vec<&Signer> = delegator.now.iter().collect();
    accept(&mut delegator.log, &ixn, &by);
    let mut message = Message::new(dip.clone(), vec![now.sign_indexed(&dip.raw, 0)]);
    message.seal_source = Some((1, ixn.said().to_string()));
    assert_eq!(delegator.log.process(message).unwrap(), Outcome::Accepted);
    let subject = Subject {
        log: delegator.log,
        pre: dip.pre().to_string(),
        said: dip.said().to_string(),
        now: vec![now],
        next: vec![next],
    };
    (subject, delegator.pre)
}
