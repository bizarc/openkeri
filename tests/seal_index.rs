//! Finding the event that anchors a seal in a log held in memory. A store of registry events
//! opens by asking the issuer's log for the anchor of each, so the time to open follows how the
//! log finds one: with an index of its seals it grows with the count of events, and not with
//! its square.
//!
//! The timing is a test that is ignored, since a debug build signs too slowly for it:
//!
//! ```text
//! cargo test --release --test seal_index -- --ignored --nocapture
//! ```

use std::time::Instant;

use openkeri::event::{incept, interact, rotate, seal, Format, Inception, Message, Rotation};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Registries};
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::store::{Memory, Shared, Stored};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

const DT: &str = "2026-12-29T00:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// An issuer whose log, held in memory, anchors what it is given, one interaction for each.
struct Issuer {
    log: Log,
    pre: String,
    key: u8,
    sn: u128,
    prior: String,
}

impl Issuer {
    fn new() -> Self {
        let icp = incept(&Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        ))
        .unwrap();
        let mut issuer = Self {
            log: Log::new(),
            pre: icp.pre().into(),
            key: 1,
            sn: 0,
            prior: icp.said().into(),
        };
        issuer.accept(Message::new(icp.clone(), vec![]), &icp.raw);
        issuer
    }

    fn accept(&mut self, mut message: Message, raw: &[u8]) {
        message.signatures = vec![signer(self.key).sign_indexed(raw, 0)];
        self.log.process(message).unwrap();
    }

    fn anchor(&mut self, data: Vec<Value>) {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(Message::new(ixn.clone(), vec![]), &ixn.raw);
    }

    /// The recovery: a rotation in place of the event at `sn` and all after it.
    fn recover(&mut self, sn: u128) {
        let kel = self.log.kel(&self.pre).unwrap();
        let prior = kel.event_at(sn - 1).unwrap().unwrap().said().to_string();
        let rot = rotate(&Rotation {
            pre: self.pre.clone(),
            sn,
            prior,
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(3).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        self.key = 2;
        self.sn = sn;
        self.prior = rot.said().into();
        self.accept(Message::new(rot.clone(), vec![]), &rot.raw);
    }
}

/// The first accepted event that anchors the seal, found by reading every event from the first.
fn linear(log: &Log, pre: &str, seal: &Seal) -> Option<u128> {
    let kel = log.kel(pre).unwrap();
    let found = kel
        .seals()
        .map(|s| s.unwrap())
        .find(|(_, held)| held == seal)
        .map(|(sn, _)| sn);
    found
}

fn digest(n: usize) -> String {
    format!("EDigest{n:037}")
}

/// A log held in memory and the same log read through a store give the place of every seal as
/// a search from the first event does: after a recovery, for a seal anchored twice, and for a
/// field map that is data.
#[test]
fn a_seal_is_found_where_a_search_from_the_first_event_finds_it() {
    let mut issuer = Issuer::new();
    let twice = seal(&issuer.pre, 0, &digest(900));
    // Data: the labels of an event seal and one more.
    let data = json!({"i": issuer.pre, "s": "0", "d": digest(901), "x": "more"});
    issuer.anchor(vec![json!({"d": digest(1)}), twice.clone()]);
    issuer.anchor(vec![data.clone(), json!({"d": digest(2)})]);
    issuer.anchor(vec![twice.clone(), json!({"d": digest(3)}), twice.clone()]);
    issuer.anchor(vec![json!({"d": digest(4)})]);
    issuer.anchor(vec![json!({"d": digest(5)}), json!({"d": digest(1)})]);
    let asked: Vec<Seal> = (0..8)
        .map(|n| Seal::Digest { d: digest(n) })
        .chain([Seal::of(&twice).unwrap()])
        .chain([Seal::Event {
            i: issuer.pre.clone(),
            s: 0,
            d: digest(901),
        }])
        .collect();
    let check = |issuer: &Issuer| {
        let store = Shared::new(Memory::new());
        let mut stored = Stored::new(Log::new(), store.clone()).unwrap();
        let kel = issuer.log.kel(&issuer.pre).unwrap();
        for (_, message) in kel.replay().map(|r| r.unwrap()) {
            let _ = stored.update(|l| l.process(message.into_owned())).unwrap();
        }
        let through = Log::open_through(&store, 4).unwrap();
        let read = through.kel(&issuer.pre).unwrap();
        for seal in &asked {
            let found = linear(&issuer.log, &issuer.pre, seal);
            assert_eq!(kel.find_seal(seal).unwrap(), found, "{seal:?}");
            assert_eq!(read.find_seal(seal).unwrap(), found, "{seal:?}");
        }
        assert_eq!(kel.anchor_of(&issuer.pre, 0, &digest(901)).unwrap(), None);
        assert_eq!(
            kel.anchor_of(&issuer.pre, 0, &digest(900)).unwrap(),
            linear(&issuer.log, &issuer.pre, &Seal::of(&twice).unwrap())
        );
    };
    check(&issuer);
    let kel = issuer.log.kel(&issuer.pre).unwrap();
    assert_eq!(kel.find_seal(&Seal::of(&twice).unwrap()).unwrap(), Some(1));
    assert_eq!(
        kel.find_seal(&Seal::Digest { d: digest(1) }).unwrap(),
        Some(1)
    );

    // A recovery at 3 takes the second anchoring of `twice` out, and leaves the first.
    issuer.recover(3);
    check(&issuer);
    let kel = issuer.log.kel(&issuer.pre).unwrap();
    assert_eq!(kel.find_seal(&Seal::of(&twice).unwrap()).unwrap(), Some(1));
    let gone = Seal::Digest { d: digest(3) };
    assert_eq!(kel.find_seal(&gone).unwrap(), None);
    assert!(kel.superseded_anchor(&gone).unwrap());
    assert!(kel.superseded_anchor(&Seal::of(&twice).unwrap()).unwrap());
    assert!(!kel
        .superseded_anchor(&Seal::Digest { d: digest(2) })
        .unwrap());

    // What the recovery took out is anchored afresh, and found at its new place.
    issuer.anchor(vec![json!({"d": digest(3)}), json!({"d": digest(6)})]);
    check(&issuer);
    let kel = issuer.log.kel(&issuer.pre).unwrap();
    assert_eq!(kel.find_seal(&gone).unwrap(), Some(4));
    assert!(kel.superseded_anchor(&gone).unwrap());
}

/// A store of `count` registries of one issuer, each anchored by an interaction of its own, and
/// the issuer's log.
fn issued(count: usize) -> (Issuer, Shared<Memory>) {
    let format = Format::v2(Kind::Json);
    let mut issuer = Issuer::new();
    let store = Shared::new(Memory::new());
    let mut held = Stored::new(Registries::new(), store.clone()).unwrap();
    for n in 0..count {
        let nonce = format!("0ABhY2Rjc3BlY3dvcm{n:06}");
        let event = registry::incept(&issuer.pre, &nonce, DT, format).unwrap();
        issuer.anchor(vec![event.anchor().unwrap()]);
        held.update(|r| r.process(event, &issuer.log))
            .unwrap()
            .unwrap();
    }
    (issuer, store)
}

/// A store of registry events opens against a log held in memory, and holds every registry.
#[test]
fn a_store_of_registry_events_opens_against_a_log_in_memory() {
    let (issuer, store) = issued(40);
    let opened = Registries::open(&store, &issuer.log).unwrap();
    assert_eq!(opened.identifiers().count(), 40);
}

/// How long a store of registry events of one issuer takes to open, at several sizes.
#[test]
#[ignore = "a timing, for an optimized build"]
fn the_time_to_open_registries_of_one_issuer() {
    println!("registry events | open (ms) | per event (us)");
    for count in [250, 500, 1_000, 2_000, 4_000] {
        let (issuer, store) = issued(count);
        let best = (0..3)
            .map(|_| {
                let start = Instant::now();
                let opened = Registries::open(&store, &issuer.log).unwrap();
                let took = start.elapsed();
                drop(opened);
                took
            })
            .min()
            .unwrap();
        println!(
            "{count:>15} | {:>9.1} | {:>14.1}",
            best.as_secs_f64() * 1e3,
            best.as_secs_f64() * 1e6 / count as f64
        );
    }
}
