//! A small world of valid, signed things that the targets start from and the oracles compare
//! against: key event logs with several keys, witnesses and a delegation; a registry of each
//! kind with credentials issued and one revoked; signed replies and an exchange message.
//!
//! Everything is made from fixed seeds, so the world is the same on every run and the corpus
//! seeds made from it stay valid.

use std::collections::BTreeMap;

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::endpoint::Endpoints;
use openkeri::event::{
    incept, interact, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Transaction};
use openkeri::routed::{self, Heading};
use openkeri::said::Sad;
use openkeri::tel::{self, Registries};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

pub const DT0: &str = "2027-01-01T00:00:00.000000+00:00";
pub const DT1: &str = "2027-01-02T00:00:00.000000+00:00";
pub const DT2: &str = "2027-01-03T00:00:00.000000+00:00";
pub const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
pub const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";

/// A transferable signing key from a fixed seed.
pub fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A witness's key, which cannot rotate.
pub fn witness_signer(n: u8) -> Signer {
    Signer::from_seed(&[200u8.wrapping_add(n); 32], false)
}

fn keys(ns: &[u8]) -> Vec<String> {
    ns.iter().map(|n| signer(*n).public_key()).collect()
}

fn digests(ns: &[u8]) -> Vec<String> {
    ns.iter()
        .map(|n| key_digest(&signer(*n).public_key()))
        .collect()
}

/// What an accepted key event must be: the bytes it was signed as, the keys that sign it and
/// how many of them must, and the witnesses that receipt it and how many of them must.
#[derive(Debug, Clone)]
pub struct Expected {
    pub raw: Vec<u8>,
    pub keys: Vec<String>,
    pub threshold: usize,
    pub witnesses: Vec<String>,
    pub witness_threshold: usize,
}

pub struct World {
    /// Every key event message, in an order a log accepts.
    pub kel: Vec<Message>,
    /// Each event by identifier and sequence number.
    pub expected: BTreeMap<(String, u128), Expected>,
    /// The identifier with three keys, two of which must sign, and two witnesses.
    pub a: String,
    /// The identifier A delegates.
    pub d: String,
    /// The issuer: one key, no witnesses.
    pub b: String,
    /// B's latest establishment event: its sequence number and digest.
    pub b_est: (u128, String),
    /// keripy's version 1 registry events: inception, two issuances, one revocation.
    pub tel: Vec<Event>,
    /// The specification's registry: inception and two updates.
    pub transactions: Vec<Transaction>,
    /// Credentials: the first issued, the second issued and revoked, the third in the
    /// specification's registry, in version 2.
    pub credentials: Vec<Credential>,
    /// Signed replies by B: a location at DT0, the same location changed at DT1, a role, and
    /// an exchange message.
    pub replies: Vec<Message>,
    /// The log that holds every key event.
    pub log: Log,
    pub registries: Registries,
    pub states: registry::Registries,
}

fn signed(event: Event, by: &[(u32, Signer)]) -> Message {
    let signatures = by
        .iter()
        .map(|(i, s)| s.sign_indexed(&event.raw, *i))
        .collect();
    Message::new(event, signatures)
}

fn witnessed(mut message: Message, witnesses: &[Signer]) -> Message {
    message.witness_signatures = witnesses
        .iter()
        .enumerate()
        .map(|(i, w)| IndexedSignature::both(i as u32, w.sign(&message.event.raw)))
        .collect();
    message
}

impl World {
    pub fn new() -> Self {
        let mut log = Log::new();
        let mut kel = Vec::new();
        let mut expected = BTreeMap::new();
        let mut take = |m: Message, log: &mut Log, e: Expected, kel: &mut Vec<Message>| {
            let at = (m.event.pre().to_string(), m.event.sn().expect("sn"));
            let outcome = log
                .process(m.clone())
                .expect("the world's own event is accepted");
            assert_eq!(outcome, Outcome::Accepted, "{at:?}");
            expected.insert(at, e);
            kel.push(m);
        };

        // ---- A: three keys, two must sign; two witnesses, both must receipt ----
        let ws: Vec<Signer> = (1..=2).map(witness_signer).collect();
        let witnesses: Vec<String> = ws.iter().map(Signer::public_key).collect();
        let icp = incept(&Inception {
            keys: keys(&[1, 2, 3]),
            threshold: Threshold::Simple(2),
            next: digests(&[4, 5, 6]),
            next_threshold: Threshold::Simple(2),
            witnesses: witnesses.clone(),
            witness_threshold: 2,
            ..Inception::single("", "")
        })
        .expect("icp");
        let a = icp.pre().to_string();
        let expect = |raw: &[u8], k: &[u8]| Expected {
            raw: raw.to_vec(),
            keys: keys(k),
            threshold: 2,
            witnesses: witnesses.clone(),
            witness_threshold: 2,
        };
        let e = expect(&icp.raw, &[1, 2, 3]);
        let m = witnessed(signed(icp.clone(), &[(0, signer(1)), (1, signer(2))]), &ws);
        take(m, &mut log, e, &mut kel);

        let rot = rotate(&Rotation {
            pre: a.clone(),
            sn: 1,
            prior: icp.said().into(),
            keys: keys(&[4, 5, 6]),
            threshold: Threshold::Simple(2),
            next: digests(&[7, 8, 9]),
            next_threshold: Threshold::Simple(2),
            witness_threshold: 2,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .expect("rot");
        let e = expect(&rot.raw, &[4, 5, 6]);
        let m = witnessed(signed(rot.clone(), &[(0, signer(4)), (2, signer(6))]), &ws);
        take(m, &mut log, e, &mut kel);

        let ixn2 = interact(&a, 2, rot.said(), vec![json!({"note": "plain"})]).expect("ixn");
        let e = expect(&ixn2.raw, &[4, 5, 6]);
        let m = witnessed(signed(ixn2.clone(), &[(1, signer(5)), (2, signer(6))]), &ws);
        take(m, &mut log, e, &mut kel);

        // ---- D, delegated by A: A's interaction at 3 seals D's inception ----
        let dip = incept(&Inception {
            delegator: Some(a.clone()),
            ..Inception::single(&signer(20).public_key(), &digests(&[21])[0])
        })
        .expect("dip");
        let d = dip.pre().to_string();
        let ixn3 = interact(&a, 3, ixn2.said(), vec![seal(&d, 0, dip.said())]).expect("ixn");
        let e = expect(&ixn3.raw, &[4, 5, 6]);
        let m = witnessed(signed(ixn3.clone(), &[(0, signer(4)), (1, signer(5))]), &ws);
        take(m, &mut log, e, &mut kel);
        let mut m = signed(dip.clone(), &[(0, signer(20))]);
        m.seal_source = Some((3, ixn3.said().to_string()));
        let single = |raw: &[u8], k: u8| Expected {
            raw: raw.to_vec(),
            keys: keys(&[k]),
            threshold: 1,
            witnesses: vec![],
            witness_threshold: 0,
        };
        take(m, &mut log, single(&dip.raw, 20), &mut kel);

        // ---- B, the issuer: one key, no witnesses; it anchors its registries' events ----
        let bicp = incept(&Inception::single(
            &signer(30).public_key(),
            &digests(&[31])[0],
        ))
        .expect("icp");
        let b = bicp.pre().to_string();
        let b_est = (0, bicp.said().to_string());
        take(
            signed(bicp.clone(), &[(0, signer(30))]),
            &mut log,
            single(&bicp.raw, 30),
            &mut kel,
        );
        let mut prior = bicp.said().to_string();
        let mut sn = 0u128;
        let mut anchor = |seals: Vec<Value>, log: &mut Log, kel: &mut Vec<Message>| {
            sn += 1;
            let ixn = interact(&b, sn, &prior, seals).expect("ixn");
            prior = ixn.said().to_string();
            let e = single(&ixn.raw, 30);
            take(signed(ixn, &[(0, signer(30))]), log, e, kel);
        };

        // keripy's registry, version 1.
        let mut registries = Registries::new();
        let vcp = tel::registry_incept(&b, NONCE).expect("vcp");
        let registry = vcp.pre().to_string();
        let made = |n: usize, version2: bool, registry: &str| {
            let mut data = Sad::new();
            data.insert("number".into(), json!(n));
            credential_as_needed(
                &Terms {
                    issuer: b.clone(),
                    schema: SCHEMA.into(),
                    registry: Some(registry.to_string()),
                    dt: DT0.into(),
                    data,
                    ..Terms::default()
                },
                version2,
            )
        };
        let c1 = made(1, false, &registry);
        let c2 = made(2, false, &registry);
        let iss1 = tel::issue(c1.said(), &registry, DT0).expect("iss");
        let iss2 = tel::issue(c2.said(), &registry, DT0).expect("iss");
        let rev2 = tel::revoke(c2.said(), &registry, iss2.said(), DT1).expect("rev");
        let tel_events = vec![vcp, iss1, iss2, rev2];
        for event in &tel_events {
            anchor(
                vec![seal(event.pre(), event.sn().expect("sn"), event.said())],
                &mut log,
                &mut kel,
            );
            registries
                .process(event.clone(), &log)
                .expect("the world's registry event is accepted");
        }

        // The specification's registry.
        let mut states = registry::Registries::new();
        let v2 = Format::v2(openkeri::said::Kind::Json);
        let nonce = openkeri::cesr::encode("0A", &[9u8; 16]).expect("a nonce");
        let rip = registry::incept(&b, &nonce, DT0, v2).expect("rip");
        let rd = rip.registry().to_string();
        let c3 = made(3, true, &rd);
        let upd1 = registry::update(&rd, 1, rip.said(), DT0, c3.said(), "issued", v2).expect("upd");
        let upd2 =
            registry::update(&rd, 2, upd1.said(), DT1, c3.said(), "revoked", v2).expect("upd");
        let transactions = vec![rip, upd1, upd2];
        for t in &transactions {
            anchor(vec![t.anchor().expect("anchor")], &mut log, &mut kel);
            states
                .process(t.clone(), &log)
                .expect("the world's registry transaction is accepted");
        }

        // ---- replies and an exchange by B ----
        let heading = |dt: &'static str| Heading {
            sender: "",
            dt,
            route: "",
        };
        let endorse = |event: Event| {
            let mut m = Message::new(event.clone(), vec![]);
            m.endorse(
                b.clone(),
                Some(b_est.clone()),
                vec![signer(30).sign_indexed(&event.raw, 0)],
            );
            m
        };
        let v1 = Format::V1;
        let replies = vec![
            endorse(
                Endpoints::location_reply(heading(DT0), &b, "http", "http://old.example/", v1)
                    .expect("loc"),
            ),
            endorse(
                Endpoints::location_reply(heading(DT1), &b, "http", "http://new.example/", v1)
                    .expect("loc"),
            ),
            endorse(
                Endpoints::role_reply(heading(DT1), &b, "mailbox", &a, true, v1).expect("role"),
            ),
            endorse(
                routed::exchange(
                    Heading {
                        sender: &b,
                        dt: DT2,
                        route: "/news",
                    },
                    &a,
                    None,
                    Sad::new(),
                    json!({"said": "it"})
                        .as_object()
                        .cloned()
                        .unwrap_or_default(),
                    v1,
                )
                .expect("exn"),
            ),
        ];

        Self {
            kel,
            expected,
            a,
            d,
            b,
            b_est,
            tel: tel_events,
            transactions,
            credentials: vec![c1, c2, c3],
            replies,
            log,
            registries,
            states,
        }
    }

    /// Every key event message as one stream, in order.
    pub fn kel_stream(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for m in &self.kel {
            out.extend(m.encode_bytes().expect("encode"));
        }
        out
    }

    /// The replies and the exchange message as one stream.
    pub fn reply_stream(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for m in &self.replies {
            out.extend(m.encode_bytes().expect("encode"));
        }
        out
    }

    /// keripy's registry events as one stream, each with no attachments.
    pub fn tel_stream(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.tel {
            out.extend(&e.raw);
        }
        out
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

fn credential_as_needed(terms: &Terms, version2: bool) -> Credential {
    if version2 {
        openkeri::acdc::credential_as(terms, Format::v2(openkeri::said::Kind::Json))
            .expect("credential")
    } else {
        credential(terms).expect("credential")
    }
}
