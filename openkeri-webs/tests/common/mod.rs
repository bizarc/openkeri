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
    delegated_by(single(), &[])
}

/// One Ed25519 key and three witnesses, two of which must sign; and the witnesses.
pub fn witnessed() -> (Subject, Vec<Signer>) {
    let witnesses = vec![witness(61), witness(62), witness(63)];
    let (now, next) = (signer(1), signer(101));
    let mut terms = Inception::single(&now.public_key(), &key_digest(&next.public_key()));
    terms.witnesses = witnesses.iter().map(Signer::public_key).collect();
    terms.witness_threshold = 2;
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    let mut message = Message::new(icp.clone(), vec![now.sign_indexed(&icp.raw, 0)]);
    for (i, w) in witnesses.iter().enumerate() {
        message
            .witness_signatures
            .push(w.sign_indexed(&icp.raw, i as u32));
    }
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    let s = Subject {
        log,
        pre: icp.pre().into(),
        said: icp.said().into(),
        now: vec![now],
        next: vec![next],
    };
    (s, witnesses)
}

/// An identifier delegated by `delegator`, whose `witnesses` sign the event that anchors it.
pub fn delegated_by(mut delegator: Subject, witnesses: &[Signer]) -> (Subject, String) {
    use openkeri::event::{interact, seal};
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
    let mut anchor = Message::new(
        ixn.clone(),
        vec![delegator.now[0].sign_indexed(&ixn.raw, 0)],
    );
    for (i, w) in witnesses.iter().enumerate() {
        anchor
            .witness_signatures
            .push(w.sign_indexed(&ixn.raw, i as u32));
    }
    assert_eq!(delegator.log.process(anchor).unwrap(), Outcome::Accepted);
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

/// An identifier with what its controller holds to publish it: its replies, a registry, and
/// the designated aliases credentials it issued.
pub struct World {
    pub s: Subject,
    /// The witnesses of the identifier, in the order of its log.
    pub witnesses: Vec<Signer>,
    pub endpoints: Endpoints,
    pub registries: openkeri::tel::Registries,
    pub registry: String,
    pub credentials: Vec<openkeri::acdc::Credential>,
}

impl World {
    /// An identifier with one key and no witnesses, and a registry.
    pub fn new() -> Self {
        Self::of(single(), vec![])
    }

    /// An identifier with one key and three witnesses, two of which must sign.
    pub fn witnessed() -> Self {
        let (s, witnesses) = witnessed();
        Self::of(s, witnesses)
    }

    /// A delegated identifier, with its delegator's log beside its own.
    pub fn delegated() -> (Self, String) {
        let (s, delegator) = delegated();
        (Self::of(s, vec![]), delegator)
    }

    /// A delegated identifier whose delegator has three witnesses; and the witnesses.
    pub fn delegated_by_witnessed() -> (Self, String, Vec<Signer>) {
        let (delegator, witnesses) = witnessed();
        let (s, delegator) = delegated_by(delegator, &witnesses);
        (Self::of(s, vec![]), delegator, witnesses)
    }

    pub fn of(s: Subject, witnesses: Vec<Signer>) -> Self {
        let mut world = Self {
            s,
            witnesses,
            endpoints: Endpoints::new(),
            registries: openkeri::tel::Registries::new(),
            registry: String::new(),
            credentials: vec![],
        };
        let vcp = openkeri::tel::registry_incept(&world.s.pre, "0ABhY2Rjc3BlY3dvcmtyYXdh").unwrap();
        world.anchor(vec![openkeri::event::seal(vcp.pre(), 0, vcp.said())]);
        world.registry = vcp.pre().to_string();
        world.registries.process(vcp, &world.s.log).unwrap();
        world
    }

    /// An interaction event of the identifier with `seals`, signed and witnessed.
    pub fn anchor(&mut self, seals: Vec<Value>) -> u128 {
        let state = self.s.state();
        let ixn = openkeri::event::interact(&self.s.pre, state.sn + 1, &state.said, seals).unwrap();
        let mut message = Message::new(
            ixn.clone(),
            self.s
                .now
                .iter()
                .enumerate()
                .map(|(i, key)| key.sign_indexed(&ixn.raw, i as u32))
                .collect(),
        );
        for (i, w) in self.witnesses.iter().enumerate() {
            message
                .witness_signatures
                .push(w.sign_indexed(&ixn.raw, i as u32));
        }
        assert_eq!(self.s.log.process(message).unwrap(), Outcome::Accepted);
        state.sn + 1
    }

    /// Issues a designated aliases credential for `ids`.
    pub fn designate(&mut self, ids: &[String]) -> openkeri::acdc::Credential {
        self.designate_at(ids, T0)
    }

    pub fn designate_at(&mut self, ids: &[String], dt: &str) -> openkeri::acdc::Credential {
        let credential =
            openkeri_webs::aliases::designate(&self.s.pre, &self.registry, ids, dt).unwrap();
        self.issue(&credential);
        credential
    }

    /// Issues any credential of the identifier in its registry.
    pub fn issue(&mut self, credential: &openkeri::acdc::Credential) {
        let iss = openkeri::tel::issue(credential.said(), &self.registry, T0).unwrap();
        self.anchor(vec![openkeri::event::seal(iss.pre(), 0, iss.said())]);
        self.registries.process(iss, &self.s.log).unwrap();
        self.credentials.push(credential.clone());
    }

    pub fn revoke(&mut self, credential: &openkeri::acdc::Credential) {
        let iss = openkeri::tel::issue(credential.said(), &self.registry, T0).unwrap();
        let rev = openkeri::tel::revoke(credential.said(), &self.registry, iss.said(), T1).unwrap();
        self.anchor(vec![openkeri::event::seal(rev.pre(), 1, rev.said())]);
        self.registries.process(rev, &self.s.log).unwrap();
    }

    /// Designates the identifier at `example.com`, in both forms.
    pub fn designated() -> Self {
        Self::designated_as(signer(1))
    }

    /// The same for an identifier with another key.
    pub fn designated_as(key: Signer) -> Self {
        let mut world = Self::of(subject(vec![key], Threshold::Simple(1)), vec![]);
        let ids = world.s.aliases();
        world.designate(&ids);
        world
    }

    pub fn controller(&self) -> openkeri_webs::Controller<'_> {
        openkeri_webs::Controller {
            log: &self.s.log,
            endpoints: &self.endpoints,
            registries: &self.registries,
            credentials: &self.credentials,
            delegator_oobi: None,
        }
    }

    pub fn publish(&self) -> openkeri_webs::Published {
        openkeri_webs::publish(&self.s.did(), &self.controller()).unwrap()
    }
}
