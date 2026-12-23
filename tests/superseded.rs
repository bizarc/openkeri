//! What a store of registry events makes of a recovery: an event whose anchor the issuer's
//! recovery rotation superseded held when it was stored, so the store still opens, without it.
//! Anything else that does not hold is refused as before.

use openkeri::event::{
    incept, interact, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Blinded, Transaction};
use openkeri::said::Kind;
use openkeri::store::{Memory, Shared, Stored};
use openkeri::tel::{self, Status};
use openkeri::threshold::Threshold;
use serde_json::Value;

const DT: &str = "2026-12-22T00:00:00.000000+00:00";
const NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdh";
const OTHER_NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdi";
const GOOD: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";
const BAD: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// An issuer whose log anchors what it is given, one interaction at a time.
struct Issuer {
    log: Log,
    pre: String,
    key: u8,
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
        };
        issuer.accept(icp);
        issuer
    }

    fn accept(&mut self, event: Event) {
        let signature = signer(self.key).sign_indexed(&event.raw, 0);
        self.log
            .process(Message::new(event, vec![signature]))
            .unwrap();
    }

    fn said_at(&self, sn: u128) -> String {
        let kel = self.log.kel(&self.pre).unwrap();
        kel.event_at(sn).unwrap().unwrap().said().into()
    }

    fn sn(&self) -> u128 {
        self.log.kel(&self.pre).unwrap().state().unwrap().sn
    }

    fn anchor(&mut self, data: Value) {
        let sn = self.sn();
        self.accept(interact(&self.pre, sn + 1, &self.said_at(sn), vec![data]).unwrap());
    }

    fn anchor_event(&mut self, event: &Event) {
        self.anchor(seal(event.pre(), event.sn().unwrap(), event.said()));
    }

    /// The recovery: a rotation in place of the event at `sn` and all after it.
    fn recover(&mut self, sn: u128) {
        self.key = 2;
        let rot = rotate(&Rotation {
            pre: self.pre.clone(),
            sn,
            prior: self.said_at(sn - 1),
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
        self.accept(rot);
        assert_eq!(self.sn(), sn);
    }
}

fn refused<T>(result: openkeri::error::Result<T>) {
    match result {
        Err(e) => assert!(e.0.contains("does not hold"), "{}", e.0),
        Ok(_) => panic!("a stored event that does not hold was taken"),
    }
}

/// Registry events in keripy's version 1, each as a message that names its anchor or not.
fn version_1(name_the_anchor: bool) {
    let mut issuer = Issuer::new();
    let store = Shared::new(Memory::new());
    let mut held = Stored::new(tel::Registries::new(), store.clone()).unwrap();
    let take = |issuer: &mut Issuer, held: &mut Stored<tel::Registries, _>, event: &Event| {
        issuer.anchor_event(event);
        let mut message = Message::new(event.clone(), vec![]);
        if name_the_anchor {
            let sn = issuer.sn();
            message.seal_source = Some((sn, issuer.said_at(sn)));
        }
        held.update(|r| r.receive(message, &issuer.log))
            .unwrap()
            .unwrap();
    };
    let vcp = tel::registry_incept(&issuer.pre, NONCE).unwrap();
    take(&mut issuer, &mut held, &vcp);
    let good = tel::issue(GOOD, vcp.pre(), DT).unwrap();
    take(&mut issuer, &mut held, &good);
    // From here on the thief signs: an issuance, its revocation, and a registry.
    let stolen_at = issuer.sn() + 1;
    let bad = tel::issue(BAD, vcp.pre(), DT).unwrap();
    take(&mut issuer, &mut held, &bad);
    let rev = tel::revoke(BAD, vcp.pre(), bad.said(), DT).unwrap();
    take(&mut issuer, &mut held, &rev);
    let theirs = tel::registry_incept(&issuer.pre, OTHER_NONCE).unwrap();
    take(&mut issuer, &mut held, &theirs);
    drop(held);

    // A log that never held the anchors has superseded nothing, so the records do not hold.
    let mut stranger = Issuer::new();
    stranger.anchor_event(&vcp);
    stranger.anchor_event(&good);
    refused(tel::Registries::open(&store, &stranger.log));
    refused(tel::Registries::open_through(&store, &stranger.log, 4));

    issuer.recover(stolen_at);
    let check = |held: &tel::Registries, _log: &Log| {
        let status = |c: &str| held.status(vcp.pre(), c).unwrap();
        assert!(matches!(status(GOOD), Status::Issued { .. }));
        assert!(matches!(status(BAD), Status::NotIssued));
        assert!(held.registry(theirs.pre()).unwrap().is_none());
    };
    check(
        &tel::Registries::open(&store, &issuer.log).unwrap(),
        &issuer.log,
    );
    for limit in [1, 4] {
        let held = tel::Registries::open_through(&store, &issuer.log, limit).unwrap();
        check(&held, &issuer.log);
    }

    // The owner anchors the same event again: it is stored beside the record left out.
    let mut held = Stored::open(store.clone(), |s| tel::Registries::open(s, &issuer.log)).unwrap();
    take(&mut issuer, &mut held, &bad);
    drop(held);
    let whole = tel::Registries::open(&store, &issuer.log).unwrap();
    let through = tel::Registries::open_through(&store, &issuer.log, 1).unwrap();
    for held in [whole, through] {
        let status = held.status(vcp.pre(), BAD).unwrap();
        assert!(matches!(status, Status::Issued { .. }), "{status:?}");
    }
}

#[test]
fn a_registry_store_opens_after_a_recovery_without_the_events_it_undid() {
    version_1(false);
    version_1(true);
}

#[test]
fn a_blinded_registry_store_opens_after_a_recovery_without_the_events_it_undid() {
    let json = || Format::v2(Kind::Json);
    let mut issuer = Issuer::new();
    let store = Shared::new(Memory::new());
    let mut held = Stored::new(registry::Registries::new(), store.clone()).unwrap();
    let take =
        |issuer: &mut Issuer, held: &mut Stored<registry::Registries, _>, e: &Transaction| {
            issuer.anchor(e.anchor().unwrap());
            held.update(|r| r.process(e.clone(), &issuer.log))
                .unwrap()
                .unwrap();
        };
    let rip = registry::incept(&issuer.pre, NONCE, DT, json()).unwrap();
    take(&mut issuer, &mut held, &rip);
    let block = |state: &str| Blinded::new(OTHER_NONCE, GOOD, state).unwrap();
    let blinded = |sn: u128, prior: &str, state: &str| {
        registry::blind_update(rip.registry(), sn, prior, DT, &block(state).d, json()).unwrap()
    };
    let first = blinded(1, rip.said(), "issued");
    take(&mut issuer, &mut held, &first);
    held.update(|r| r.disclose(rip.registry(), block("issued")))
        .unwrap()
        .unwrap();
    // The thief's: two updates, the first one's block, and a registry.
    let stolen_at = issuer.sn() + 1;
    let second = blinded(2, first.said(), "revoked");
    take(&mut issuer, &mut held, &second);
    held.update(|r| r.disclose(rip.registry(), block("revoked")))
        .unwrap()
        .unwrap();
    let third = blinded(3, second.said(), "issued");
    take(&mut issuer, &mut held, &third);
    let theirs = registry::incept(&issuer.pre, OTHER_NONCE, DT, json()).unwrap();
    take(&mut issuer, &mut held, &theirs);
    drop(held);

    let mut stranger = Issuer::new();
    stranger.anchor(rip.anchor().unwrap());
    stranger.anchor(first.anchor().unwrap());
    refused(registry::Registries::open(&store, &stranger.log));

    issuer.recover(stolen_at);
    let open = |issuer: &Issuer| {
        let mut all = vec![registry::Registries::open(&store, &issuer.log).unwrap()];
        for limit in [1, 4] {
            all.push(registry::Registries::open_through(&store, &issuer.log, limit).unwrap());
        }
        all
    };
    for held in open(&issuer) {
        let kept = held.registry(rip.registry()).unwrap().unwrap();
        assert_eq!(kept.events().count(), 2);
        assert!(kept.disclosed(&block("issued").d).unwrap().is_some());
        assert!(kept.disclosed(&block("revoked").d).unwrap().is_none());
        assert!(held.registry(theirs.registry()).unwrap().is_none());
    }

    // The owner's next update takes the place of the thief's first; the thief's second, and
    // the block of the first, are still in the store.
    let mut held = Stored::open(store.clone(), |s| {
        registry::Registries::open(s, &issuer.log)
    })
    .unwrap();
    let after = blinded(2, first.said(), "suspended");
    take(&mut issuer, &mut held, &after);
    drop(held);
    for held in open(&issuer) {
        let kept = held.registry(rip.registry()).unwrap().unwrap();
        assert_eq!(kept.events().last().unwrap().unwrap().said(), after.said());
        assert_eq!(kept.events().count(), 3);
    }
}
