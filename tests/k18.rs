//! Roadmap row K18: what this crate asks of a ledger and the check an
//! implementation is tried with, a registrar and a log that count only what
//! a ledger holds for good, Merkle proofs that travel beside a registry,
//! and a witness that takes the registry events its issuer sends.

use std::cell::Cell;

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::ledger::{self, Entry, Found, Ledger, Memory, Read};
use openkeri::mailbox::Mailbox;
use openkeri::merkle;
use openkeri::observer::Observer;
use openkeri::registrar::{self, Registered, Registrar};
use openkeri::registry;
use openkeri::routed::{self, Heading};
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::store::{self, Stored};
use openkeri::tel;
use openkeri::witness::Witness;
use openkeri::{Error, Result};
use serde_json::{json, Value};

const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn backer(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// A controller with one key, and its events as it makes them.
struct Controller {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
    sent: Vec<Message>,
}

impl Controller {
    fn new(key: u8, terms: Inception) -> Self {
        let icp = incept(&terms).unwrap();
        Self {
            key,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            sent: vec![signed(icp, &signer(key))],
        }
    }

    fn terms(key: u8) -> Inception {
        Inception::single(
            &signer(key).public_key(),
            &key_digest(&signer(key + 1).public_key()),
        )
    }

    fn anchor(&mut self, seals: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        let message = signed(ixn, &signer(self.key));
        self.sent.push(message.clone());
        message
    }
}

// ---- the ledger ----

/// A ledger that breaks one rule, for the check to name.
struct Broken {
    entries: Vec<Entry>,
    fault: &'static str,
    asked: Cell<u32>,
}

impl Broken {
    fn new(fault: &'static str) -> Self {
        Self {
            entries: Vec::new(),
            fault,
            asked: Cell::new(0),
        }
    }
}

impl Read for Broken {
    fn find(&self, entry: &Entry) -> Result<Found> {
        self.asked.set(self.asked.get() + 1);
        let place = self.entries.iter().position(|held| match self.fault {
            // It finds an entry by its place in the log, whatever the digest.
            "ignores the digest" => held.pre == entry.pre && held.sn == entry.sn,
            _ => held == entry,
        });
        Ok(match (place, self.fault) {
            (None, _) => Found::Absent,
            // It gives another reference each time it is asked.
            (Some(_), "changes the reference") => Found::Final(self.asked.get().to_string()),
            (Some(place), _) => Found::Final(place.to_string()),
        })
    }
}

impl Ledger for Broken {
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        // It answers that it wrote the entry, and holds nothing.
        if self.fault == "forgets" {
            return Ok(Found::Final("0".into()));
        }
        if !self.entries.contains(entry) {
            self.entries.push(entry.clone());
        }
        self.find(entry)
    }
}

#[test]
fn a_ledger_is_tried_against_what_this_crate_asks_of_one() {
    // The ledger in memory keeps every rule, with entries final at once.
    let mut ledger = Memory::new();
    let checked = ledger::check(&mut ledger, "first").unwrap();
    assert_eq!(checked.anchored.len(), 3);
    assert_eq!((checked.finals, checked.pending), (3, 0));
    // A tag is used once for a ledger, and another tag runs beside it.
    let again = ledger::check(&mut ledger, "first").unwrap_err();
    assert!(again.0.contains("a tag is used once"), "{again}");
    ledger::check(&mut ledger, "second").unwrap();
    assert_eq!(ledger.len(), 6);

    // A ledger that confirms later passes too, and says what is still pending.
    let mut slow = Memory::held();
    let checked = ledger::check(&mut slow, "slow").unwrap();
    assert_eq!((checked.finals, checked.pending), (0, 3));
    slow.settle();
    assert_eq!(ledger::recheck(&slow, &checked.anchored).unwrap(), (3, 0));
    // What it drops while pending is absent again, which the rules allow.
    let mut dropped = Memory::held();
    let checked = ledger::check(&mut dropped, "dropped").unwrap();
    dropped.drop_pending();
    assert_eq!(
        ledger::recheck(&dropped, &checked.anchored).unwrap(),
        (0, 0)
    );

    // A ledger that breaks a rule is told which.
    for (fault, words) in [
        ("forgets", "absent after it was anchored"),
        ("changes the reference", "the reference changed"),
        ("ignores the digest", "finds an entry it was not given"),
    ] {
        let failed = ledger::check(&mut Broken::new(fault), "broken").unwrap_err();
        assert!(failed.0.contains(words), "{fault}: {failed}");
    }

    // The traits are reached through a box and a reference as they are directly.
    let mut boxed: Box<dyn Ledger> = Box::new(Memory::new());
    let entry = Entry {
        pre: "EIdentifier".into(),
        sn: 3,
        said: "EDigest".into(),
    };
    assert_eq!(boxed.find(&entry).unwrap(), Found::Absent);
    let found = boxed.anchor(&entry).unwrap();
    assert_eq!(found, Found::Final("0".into()));
    assert_eq!(found.reference(), Some("0"));
    assert_eq!((&boxed).find(&entry).unwrap(), found);
    assert_eq!(Found::Absent.reference(), None);
    assert!(!Found::Pending("0".into()).is_final());
}

/// The terms of an identifier whose backers are these registrars.
fn registered(key: u8, registrars: &[u8], tally: u64) -> Inception {
    let block = registrar::describe(vec![("ledger", json!("example"))]).unwrap();
    let keys: Vec<String> = registrars.iter().map(|n| backer(*n).public_key()).collect();
    Inception {
        data: keys
            .iter()
            .map(|k| {
                Seal::backer(k, block["d"].as_str().unwrap())
                    .unwrap()
                    .to_json()
            })
            .collect(),
        witnesses: keys,
        witness_threshold: tally,
        config: vec!["RB".into()],
        ..Controller::terms(key)
    }
}

/// A ledger that cannot be read or written.
struct Down;

impl Read for Down {
    fn find(&self, _: &Entry) -> Result<Found> {
        Err(Error("the ledger is not reachable".into()))
    }
}

impl Ledger for Down {
    fn anchor(&mut self, _: &Entry) -> Result<Found> {
        Err(Error("the ledger is not reachable".into()))
    }
}

#[test]
fn a_registrar_owes_an_entry_until_its_ledger_holds_it_for_good() {
    let controller = Controller::new(1, registered(1, &[0], 1));
    let icp = controller.sent[0].clone();
    let own = backer(0).public_key();
    let mut registrar = Registrar::new(&own).unwrap();
    let Registered::Anchor(entry) = registrar.register(icp.clone(), Source::Local).unwrap() else {
        panic!("the registrar backs the event");
    };
    assert_eq!(registrar.due(), std::slice::from_ref(&entry));

    // A ledger that cannot be written leaves the entry owed, and says why.
    let down = registrar.settle(&mut Down).unwrap_err();
    assert!(down.0.contains("not reachable"), "{down}");
    assert_eq!(registrar.due().len(), 1);

    // A ledger that holds the entry as pending leaves it owed too. The registrar anchors it
    // again each time, and the ledger writes it once.
    let mut ledger = Memory::held();
    assert_eq!(registrar.settle(&mut ledger).unwrap(), 0);
    assert_eq!(registrar.settle(&mut ledger).unwrap(), 0);
    assert_eq!(ledger.len(), 1);
    assert!(!registrar
        .log
        .on_ledger(&entry.pre, &entry.said, &own)
        .unwrap());
    // The ledger drops what was pending: the next settling writes the entry again.
    ledger.drop_pending();
    assert!(ledger.is_empty());
    assert_eq!(registrar.settle(&mut ledger).unwrap(), 0);
    assert_eq!(ledger.len(), 1);
    // Once the ledger holds it for good, the registrar owes nothing and counts its support.
    ledger.settle();
    assert_eq!(registrar.settle(&mut ledger).unwrap(), 1);
    assert!(registrar.due().is_empty());
    assert!(registrar
        .log
        .on_ledger(&entry.pre, &entry.said, &own)
        .unwrap());
    assert_eq!(registrar.settle(&mut ledger).unwrap(), 0);
}

#[test]
fn a_log_counts_a_registrar_only_when_its_ledger_holds_the_event_for_good() {
    // Two of three registrars must hold the event.
    let controller = Controller::new(1, registered(1, &[0, 1, 2], 2));
    let icp = controller.sent[0].clone();
    let [r0, r1, r2] = [0, 1, 2].map(|n| backer(n).public_key());
    let entry = Entry {
        pre: controller.pre.clone(),
        sn: 0,
        said: icp.event.said().to_string(),
    };

    let mut validator = Log::new();
    assert_eq!(
        validator.receive(icp.clone(), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    // The log says what it waits on: the event's entry, on each registrar's ledger.
    let mut wanted = validator.wanted().unwrap();
    wanted.sort();
    let mut expected: Vec<(String, Entry)> =
        [&r0, &r1, &r2].map(|r| (r.clone(), entry.clone())).to_vec();
    expected.sort();
    assert_eq!(wanted, expected);

    // A ledger that cannot be read is an error, and counts for nothing.
    let down = validator.read_ledger(&r0, &Down).unwrap_err();
    assert!(down.0.contains("not reachable"), "{down}");
    // A ledger that does not hold the entry, or holds it as pending, counts for nothing.
    let mut first = Memory::held();
    assert_eq!(validator.read_ledger(&r0, &first).unwrap(), 0);
    first.anchor(&entry).unwrap();
    assert_eq!(validator.read_ledger(&r0, &first).unwrap(), 0);
    assert!(!validator.on_ledger(&entry.pre, &entry.said, &r0).unwrap());
    // Final on one ledger is one registrar of the two the event needs.
    first.settle();
    assert_eq!(validator.read_ledger(&r0, &first).unwrap(), 1);
    assert!(validator.kel(&controller.pre).is_none());
    assert_eq!(validator.wanted().unwrap().len(), 2);
    // The same ledger read in another registrar's name is that registrar's support: a
    // validator reads each registrar's own ledger, and which ledger that is, is its to know.
    // A ledger with another event at that place is not support for this one.
    let mut second = Memory::new();
    second
        .anchor(&Entry {
            said: "EAnotherEvent".into(),
            ..entry.clone()
        })
        .unwrap();
    assert_eq!(validator.read_ledger(&r1, &second).unwrap(), 0);
    second.anchor(&entry).unwrap();
    assert_eq!(validator.read_ledger(&r1, &second).unwrap(), 1);
    assert!(validator.kel(&controller.pre).is_some());
    // Nothing more is wanted once the event is held.
    assert!(validator.wanted().unwrap().is_empty());
    assert_eq!(validator.read_ledger(&r2, &second).unwrap(), 0);

    // A log backed by witnesses wants nothing of any ledger.
    let witnessed = Controller::new(
        5,
        Inception {
            witnesses: vec![backer(7).public_key()],
            witness_threshold: 1,
            ..Controller::terms(5)
        },
    );
    let mut other = Log::new();
    other
        .receive(witnessed.sent[0].clone(), Source::Remote)
        .unwrap();
    assert!(other.wanted().unwrap().is_empty());
}

// ---- proofs beside a registry ----

struct Observing {
    observer: Observer,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Observing {
    fn new() -> Self {
        Self {
            observer: Observer::new(),
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        }
    }

    fn answer(&mut self, request: &Request) -> Response {
        http::observer(
            &mut self.observer,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }

    fn put(&mut self, path: &str, body: &[u8]) -> Response {
        self.answer(&http::put(body, path))
    }
}

#[test]
fn a_proof_travels_beside_a_registry_and_its_events_are_taken_in_under_it() {
    let format = Format::v2(Kind::Json);
    let mut issuer = Controller::new(1, Controller::terms(1));
    let mut registrar = Observing::new();
    let feed = |to: &mut Observing, message: &Message| {
        to.observer
            .log
            .receive(message.clone(), Source::Remote)
            .unwrap();
    };
    feed(&mut registrar, &issuer.sent[0]);

    // A registry whose inception has a seal of its own, and whose two updates are anchored
    // with other events under one Merkle root each.
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcw", NOW, format).unwrap();
    let rd = rip.said().to_string();
    feed(&mut registrar, &issuer.anchor(vec![rip.anchor().unwrap()]));
    registrar
        .observer
        .registries
        .process(rip.clone(), &registrar.observer.log)
        .unwrap();
    let credential = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    let issued = registry::update(&rd, 1, &rd, NOW, credential, "issued", format).unwrap();
    let revoked =
        registry::update(&rd, 2, issued.said(), NOW, credential, "revoked", format).unwrap();
    let mut proofs = Vec::new();
    for (event, beside) in [(&issued, "EOtherEventA"), (&revoked, "EOtherEventB")] {
        // The digests beside it are of events of other registries.
        let other = openkeri::cesr::digest(beside.as_bytes());
        let leaves = vec![other.clone(), event.said().to_string(), other];
        let root = merkle::root("E", &leaves).unwrap();
        feed(
            &mut registrar,
            &issuer.anchor(vec![merkle::seal(&root).unwrap().to_json()]),
        );
        let proof = merkle::proof("E", &leaves, 1).unwrap();
        registrar
            .observer
            .registries
            .process_in_tree(event.clone(), &proof, &registrar.observer.log)
            .unwrap();
        proofs.push(proof);
    }

    // The registrar serves the events as a stream, and the proofs beside it by sequence
    // number. The inception has none: its seal is its own.
    let stream = registrar.answer(&Request::get(&format!("/registry/{rd}")));
    assert_eq!(stream.status, 200);
    let served = registrar.answer(&Request::get(&format!("/registry/{rd}/proofs")));
    assert_eq!(served.status, 200);
    assert_eq!(served.header("Content-Type"), Some("application/json"));
    let map: Value = serde_json::from_slice(&served.body).unwrap();
    assert_eq!(
        map,
        json!({ "1": proofs[0].to_json(), "2": proofs[1].to_json() })
    );
    let unknown = registrar.answer(&Request::get("/registry/ENoSuchRegistry/proofs"));
    assert_eq!(unknown.status, 404);

    // An observer with the issuer's log and no proofs stops at the first event under a root,
    // and keeps the inception before it.
    let mut observer = Observing::new();
    for message in &issuer.sent {
        feed(&mut observer, message);
    }
    let stopped = observer.put("/registry", &stream.body);
    assert_eq!(stopped.status, 400);
    assert!(
        stopped.reason().contains("does not anchor"),
        "{}",
        stopped.reason()
    );
    let held = |o: &Observing| {
        o.observer
            .registries
            .registry(&rd)
            .unwrap()
            .unwrap()
            .events()
            .count()
    };
    assert_eq!(held(&observer), 1);

    // Proofs that are not proofs are refused. A proof of another event is held, and shows
    // nothing: the event it is offered for is still refused.
    let path = format!("/registry/{rd}/proofs");
    assert_eq!(observer.put(&path, b"[]").status, 400);
    assert_eq!(observer.put(&path, b"{\"x\": {}}").status, 400);
    let swapped = json!({ "1": proofs[1].to_json() }).to_string();
    assert_eq!(observer.put(&path, swapped.as_bytes()).status, 204);
    let refused = observer.put("/registry", &stream.body);
    assert_eq!(refused.status, 400);
    assert!(
        refused.reason().contains("anchors no Merkle root"),
        "{}",
        refused.reason()
    );
    assert_eq!(held(&observer), 1);

    // With the proofs handed over first, the stream is taken in whole.
    assert_eq!(observer.put(&path, &served.body).status, 204);
    assert_eq!(observer.put("/registry", &stream.body).status, 204);
    assert_eq!(held(&observer), 3);
    let registry::State::Stated(standing) =
        observer.observer.registries.state(&rd, credential).unwrap()
    else {
        panic!("the registry states the credential");
    };
    assert_eq!(standing.state, "revoked");
    assert_eq!(standing.anchored_at, 3);

    // The observer serves what it took, proofs included, so the next reader takes it from
    // the observer as it would from the registrar.
    let again = observer.answer(&Request::get(&path));
    assert_eq!(again.body, served.body);
    let copy = observer.answer(&Request::get(&format!("/registry/{rd}")));
    assert_eq!(copy.body, stream.body);
    // Events already held are taken again without their proofs, and a proof for an event
    // already held is not kept.
    assert_eq!(observer.put("/registry", &stream.body).status, 204);
    let kept = observer
        .observer
        .registries
        .offer_proofs(&rd, &map)
        .unwrap();
    assert_eq!(kept, 0);

    // The proofs are stored with their events: an observer opened from its store serves them.
    let stored = Stored::new(observer.observer, store::Memory::new()).unwrap();
    let (_, kept) = stored.into_parts();
    let opened = Observer::open(&kept).unwrap();
    assert_eq!(opened.proofs(&rd).unwrap().unwrap(), served.body);

    // No more proofs wait than the limit, whoever sends them.
    let mut flooded = registry::Registries::new();
    let many: serde_json::Map<String, Value> = (0..registry::WAITING_PROOFS + 1)
        .map(|n| (format!("{n:x}"), proofs[0].to_json()))
        .collect();
    let full = flooded
        .offer_proofs("ENoSuchRegistry", &Value::Object(many))
        .unwrap_err();
    assert!(full.0.contains("already wait"), "{full}");
}

/// An event of a registry of the specification that waits is dropped on the caller's word, in
/// the registries and in their store, and is taken when it comes again with its anchor.
#[test]
fn a_waiting_event_of_a_registry_of_the_specification_is_dropped_by_the_caller() {
    let format = Format::v2(Kind::Json);
    let mut issuer = Controller::new(3, Controller::terms(3));
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcw", NOW, format).unwrap();
    let rd = rip.said().to_string();
    let held = (Log::new(), registry::Registries::new());
    let mut stored = Stored::new(held, store::Memory::new()).unwrap();

    // Before the log that anchors it, the inception waits.
    stored
        .update(|(log, registries)| registries.receive(rip.clone(), vec![], log).map(|_| ()))
        .unwrap()
        .unwrap();
    assert_eq!(stored.1.escrowed().count(), 1);
    // One the caller keeps stays; one it does not keep goes, from the store too.
    stored
        .update(|(_, registries)| registries.retain_escrowed(|_, event| event.said() == rd))
        .unwrap();
    assert_eq!(stored.1.escrowed().count(), 1);
    stored
        .update(|(_, registries)| {
            registries.retain_escrowed(|wait, event| {
                assert_eq!(wait, tel::Wait::Anchor);
                event.said() != rd
            })
        })
        .unwrap();
    assert_eq!(stored.1.escrowed().count(), 0);
    let (_, kept) = stored.into_parts();
    let log = Log::open(&kept).unwrap();
    let mut registries = registry::Registries::open(&kept, &log).unwrap();
    assert_eq!(registries.escrowed().count(), 0);

    // Nothing waits for the anchor when it comes; the event sent again is taken.
    issuer.anchor(vec![rip.anchor().unwrap()]);
    let mut log = Log::new();
    for message in &issuer.sent {
        log.process(message.clone()).unwrap();
    }
    registries.retry(&log);
    assert!(registries.registry(&rd).unwrap().is_none());
    registries.process(rip, &log).unwrap();
    assert!(registries.registry(&rd).unwrap().is_some());
}

// ---- registry events at a witness ----

struct Witnessing {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Witnessing {
    fn answer(&mut self, request: &Request) -> Response {
        http::witness(
            &mut self.witness,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }

    fn post(&mut self, message: &Message) -> Response {
        self.answer(&http::post(message, None, "/").unwrap())
    }
}

#[test]
fn a_witness_answers_a_registry_event_it_backs_with_its_signature() {
    let mut host = Witnessing {
        witness: Witness::new(backer(0)).unwrap(),
        endpoints: Endpoints::new(),
        mailbox: Mailbox::new(),
    };
    let own = host.witness.pre().to_string();
    let mut issuer = Controller::new(
        1,
        Inception {
            witnesses: vec![own.clone()],
            witness_threshold: 1,
            ..Controller::terms(1)
        },
    );
    assert!(host.post(&issuer.sent[0]).status < 300);
    let vcp = tel::registry_incept_backed(
        &issuer.pre,
        "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
        std::slice::from_ref(&own),
        Some(1),
    )
    .unwrap();
    let seal = json!({"i": vcp.pre(), "s": "0", "d": vcp.said()});
    // Sent before its anchor, the inception is held and the answer carries nothing.
    let unsigned = Message::new(vcp.clone(), vec![]);
    assert_eq!(host.post(&unsigned).status, 204);
    let anchoring = issuer.anchor(vec![seal]);
    assert!(host.post(&anchoring).status < 300);
    // Sent again after it, the answer is the inception with the witness's signature as
    // backer, and the witness holds the registry.
    let answered = host.post(&unsigned);
    assert_eq!(answered.status, 200, "{}", answered.reason());
    let [signed] = &Message::parse_bytes(&answered.body).unwrap()[..] else {
        panic!("one message")
    };
    assert_eq!(signed.event, vcp);
    assert_eq!(signed.witness_signatures.len(), 1);
    assert_eq!(signed.witness_signatures[0].index, 0);
    let held = host.witness.tel.registry(vcp.pre()).unwrap().unwrap();
    assert_eq!(
        held.management().unwrap()[0].signatures,
        signed.witness_signatures
    );
}

#[test]
fn a_witness_takes_the_registry_events_its_issuer_sends() {
    let mut host = Witnessing {
        witness: Witness::new(backer(0)).unwrap(),
        endpoints: Endpoints::new(),
        mailbox: Mailbox::new(),
    };
    let own = host.witness.pre().to_string();
    let mut issuer = Controller::new(
        1,
        Inception {
            witnesses: vec![own.clone()],
            witness_threshold: 1,
            ..Controller::terms(1)
        },
    );
    assert!(host.post(&issuer.sent[0]).status < 300);

    // The issuer anchors each registry event in its log, has the anchoring event witnessed,
    // and then sends the registry event to its witness, as keripy does.
    let credential = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let publish = |issuer: &mut Controller, event: Event| {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        let anchoring = issuer.anchor(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((issuer.sn, issuer.prior.clone()));
        (anchoring, message)
    };
    let (anchoring, vcp) = publish(&mut issuer, vcp);
    assert!(host.post(&anchoring).status < 300);
    let taken = host.post(&vcp);
    assert_eq!(taken.status, 204, "{}", taken.reason());
    assert!(host.witness.tel.registry(&registry).unwrap().is_some());

    // An issuance that arrives before the event that anchors it waits, and counts once the
    // witness holds that event.
    let (anchoring, iss) = publish(&mut issuer, tel::issue(credential, &registry, NOW).unwrap());
    assert_eq!(host.post(&iss).status, 204);
    assert_eq!(
        host.witness.tel.status(&registry, credential).unwrap(),
        tel::Status::NotIssued
    );
    assert!(host.post(&anchoring).status < 300);
    assert_eq!(
        host.witness.tel.status(&registry, credential).unwrap(),
        tel::Status::Issued { anchored_at: 2 }
    );

    // keripy's request for the registry is answered with its events: all, or one
    // credential's after the management events.
    let asked = host.answer(&Request::get(&format!("/query?typ=tel&reg={registry}")));
    assert_eq!(asked.status, 200);
    let events = Message::parse_bytes(&asked.body).unwrap();
    let ilks: Vec<&str> = events.iter().map(|m| m.event.ilk()).collect();
    assert_eq!(ilks, ["vcp", "iss"]);
    assert_eq!(events[1].seal_source, Some((2, issuer.prior.clone())));
    let one = host.answer(&Request::get(&format!(
        "/query?typ=tel&reg={registry}&vcid={credential}"
    )));
    assert_eq!(one.body, asked.body);
    let none = host.answer(&Request::get("/query?typ=tel&reg=ENoSuchRegistry"));
    assert_eq!(none.status, 404);

    // So is keripy's query message at the route `tels`, and the answer is also left in the
    // mailbox of the asker.
    let query = |registry: &str, credential: &str| {
        let q = json!({ "ri": registry, "i": credential, "src": own })
            .as_object()
            .unwrap()
            .clone();
        let heading = Heading {
            sender: "",
            dt: NOW,
            route: "tels",
        };
        let event = routed::query(heading, "", q, Format::V1).unwrap();
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: issuer.pre.clone(),
            at: None,
            signatures: vec![signer(1).sign_indexed(&event.raw, 0)],
        });
        message
    };
    let answered = host.post(&query(&registry, credential));
    assert!(answered.status < 300, "{}", answered.reason());
    let mut places = [("/replay".to_string(), 0)].into_iter().collect();
    let left = host.mailbox.stream(&issuer.pre, &mut places).unwrap();
    let left = Message::parse_bytes(&left).unwrap();
    assert_eq!(left.len(), 2);
    assert_eq!(left[1].event.said(), iss.event.said());
    let unknown = host.post(&query("ENoSuchRegistry", ""));
    assert_eq!(unknown.status, 404);

    // A revocation follows the same way.
    let (anchoring, rev) = publish(
        &mut issuer,
        tel::revoke(credential, &registry, iss.event.said(), NOW).unwrap(),
    );
    assert!(host.post(&anchoring).status < 300);
    assert_eq!(host.post(&rev).status, 204);
    assert_eq!(
        host.witness.tel.status(&registry, credential).unwrap(),
        tel::Status::Revoked {
            issued_at: 2,
            revoked_at: 3
        }
    );

    // The witness keeps the registry in its store with its logs, and opens with it again.
    let stored = Stored::new(host.witness, store::Memory::new()).unwrap();
    let (_, kept) = stored.into_parts();
    let opened = Witness::open(backer(0), &kept).unwrap();
    assert_eq!(opened.pre(), own);
    assert_eq!(
        opened.tel.status(&registry, credential).unwrap(),
        tel::Status::Revoked {
            issued_at: 2,
            revoked_at: 3
        }
    );
    assert_eq!(
        Message::parse_bytes(&opened.registry_replay(&registry, None).unwrap())
            .unwrap()
            .len(),
        3
    );
}

// ---- the JSON interface ----

fn ask(operation: &str, arguments: Value) -> Value {
    let answer: Value =
        serde_json::from_str(&openkeri::api::call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

#[test]
fn the_json_interface_gives_what_a_log_waits_on_and_takes_proofs_with_a_stream() {
    // A party's log holds an event back for its registrars, says which entries it waits on,
    // and is told what a ledger was read to hold.
    let controller = Controller::new(1, registered(1, &[0], 1));
    let icp = controller.sent[0].clone();
    let own = backer(0).public_key();
    let party = ask("party.open", json!({}))["party"].as_u64().unwrap();
    let taken = ask(
        "party.take",
        json!({ "party": party, "stream": icp.encode().unwrap() }),
    );
    assert_eq!(taken["taken"][0]["outcome"], "escrowed", "{taken}");
    let wanted = ask("party.wanted", json!({ "party": party }));
    assert_eq!(
        wanted["wanted"],
        json!([{ "registrar": own, "pre": controller.pre, "sn": 0, "said": icp.event.said() }])
    );
    let told = ask(
        "party.anchored",
        json!({ "party": party, "registrar": own, "pre": controller.pre, "said": icp.event.said() }),
    );
    assert_eq!(told["wanted"], 0);
    let state = ask(
        "party.state",
        json!({ "party": party, "pre": controller.pre }),
    );
    assert_eq!(state["identifier"]["events"][0]["said"], icp.event.said());

    // Registry events under a Merkle root are taken with their proofs, and the party gives
    // the proofs again for the next reader.
    let format = Format::v2(Kind::Json);
    let mut issuer = Controller::new(3, Controller::terms(3));
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcw", NOW, format).unwrap();
    let rd = rip.said().to_string();
    let leaves = vec![rd.clone(), openkeri::cesr::digest(b"another event")];
    let root = merkle::root("E", &leaves).unwrap();
    issuer.anchor(vec![merkle::seal(&root).unwrap().to_json()]);
    let mut stream = String::new();
    for message in &issuer.sent {
        stream += &message.encode().unwrap();
    }
    stream += std::str::from_utf8(&rip.raw).unwrap();
    let proof = merkle::proof("E", &leaves, 0).unwrap();

    let without = ask("party.open", json!({}))["party"].as_u64().unwrap();
    // Without the proof nothing shows the event's anchor, so it waits. The proof may come after
    // it, to a party opened again from its records.
    let taken = ask("party.take", json!({ "party": without, "stream": stream }));
    assert_eq!(taken["refused"], json!([]), "{taken}");
    assert_eq!(
        taken["taken"].as_array().unwrap().last().unwrap()["outcome"],
        "escrowed",
        "{taken}"
    );
    assert_eq!(
        ask("party.proofs", json!({ "party": without, "registry": rd }))["held"],
        false
    );
    let proofs = json!({ rd.as_str(): { "0": proof.to_json() } });
    let without = opened_again(without);
    ask(
        "party.take",
        json!({ "party": without, "stream": "", "proofs": proofs }),
    );
    let held = ask("party.proofs", json!({ "party": without, "registry": rd }));
    assert_eq!(held["proofs"], json!({ "0": proof.to_json() }));

    // The proof is kept beside an event that waits for its issuer's log.
    let early = ask("party.open", json!({}))["party"].as_u64().unwrap();
    let event = std::str::from_utf8(&rip.raw).unwrap();
    let taken = ask(
        "party.take",
        json!({ "party": early, "stream": event, "proofs": proofs }),
    );
    assert_eq!(taken["taken"][0]["outcome"], "escrowed", "{taken}");
    let early = opened_again(early);
    let log = stream.strip_suffix(event).unwrap();
    ask("party.take", json!({ "party": early, "stream": log }));
    let held = ask("party.proofs", json!({ "party": early, "registry": rd }));
    assert_eq!(held["proofs"], json!({ "0": proof.to_json() }));

    let with = ask("party.open", json!({}))["party"].as_u64().unwrap();
    let taken = ask(
        "party.take",
        json!({ "party": with, "stream": stream, "proofs": { rd.as_str(): { "0": proof.to_json() } } }),
    );
    assert_eq!(taken["refused"], json!([]), "{taken}");
    let held = ask("party.proofs", json!({ "party": with, "registry": rd }));
    assert_eq!(held["proofs"], json!({ "0": proof.to_json() }));
}

/// A party opened from the records of another.
fn opened_again(party: u64) -> u64 {
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    ask("party.open", json!({ "records": records }))["party"]
        .as_u64()
        .unwrap()
}

/// The events of a registry of the specification may come in any order, and before the log that
/// anchors them. Each waits for what it lacks, with the blocks attached to it, and an event that
/// can never hold is refused at once.
#[test]
fn a_registry_of_the_specification_that_comes_early_waits_for_its_log() {
    let format = Format::v2(Kind::Json);
    let credential = openkeri::cesr::digest(b"a credential");
    let mut issuer = Controller::new(3, Controller::terms(3));
    let nonce = "0ABhY2Rjc3BlY3dvcmtyYXcw";
    let rip = registry::incept(&issuer.pre, nonce, NOW, format).unwrap();
    let rd = rip.said().to_string();
    let block = registry::Blinded::new(nonce, &credential, "issued").unwrap();
    let bup = registry::blind_update(&rd, 1, &rd, NOW, &block.d, format).unwrap();
    let upd = registry::update(&rd, 2, bup.said(), NOW, &credential, "revoked", format).unwrap();
    let mut log = String::new();
    issuer.anchor(vec![rip.anchor().unwrap()]);
    issuer.anchor(vec![bup.anchor().unwrap()]);
    for message in &issuer.sent {
        log += &message.encode().unwrap();
    }
    let sent = issuer.sent.len();
    issuer.anchor(vec![upd.anchor().unwrap()]);
    let last: String = issuer.sent[sent..]
        .iter()
        .map(|message| message.encode().unwrap())
        .collect();
    let text = |event: &registry::Transaction| String::from_utf8(event.raw.clone()).unwrap();
    let blinded = text(&bup) + &block.attachment().unwrap();
    let state = |party: u64| {
        ask(
            "party.registry",
            json!({ "party": party, "registry": rd, "credential": credential }),
        )["stated"]["state"]
            .clone()
    };

    // The latest event first, and all of them before the log, in one stream.
    let party = ask("party.open", json!({}))["party"].as_u64().unwrap();
    let stream = format!("{}{blinded}{}{log}{last}", text(&upd), text(&rip));
    let taken = ask("party.take", json!({ "party": party, "stream": stream }));
    assert_eq!(taken["refused"], json!([]), "{taken}");
    for event in 0..3 {
        assert_eq!(taken["taken"][event]["outcome"], "escrowed", "{taken}");
    }
    assert_eq!(state(party), "revoked");

    // One at a time, with the party opened from its records after each: what waits is kept, and
    // the block with it, and nothing is stated that the log does not anchor.
    let mut party = ask("party.open", json!({}))["party"].as_u64().unwrap();
    for event in [text(&upd), blinded.clone(), text(&rip)] {
        ask("party.take", json!({ "party": party, "stream": event }));
        party = opened_again(party);
        assert_ne!(state(party), "issued");
        assert_ne!(state(party), "revoked");
    }
    ask("party.take", json!({ "party": party, "stream": log }));
    assert_eq!(state(party), "issued", "the revocation has no anchor yet");
    party = opened_again(party);
    ask("party.take", json!({ "party": party, "stream": last }));
    assert_eq!(state(party), "revoked");

    // An event that names another event as the one before it is refused, and does not wait.
    let other = registry::update(&rd, 3, &rd, NOW, &credential, "issued", format).unwrap();
    issuer.anchor(vec![other.anchor().unwrap()]);
    let stream = issuer.sent.last().unwrap().encode().unwrap() + &text(&other);
    let taken = ask("party.take", json!({ "party": party, "stream": stream }));
    assert_eq!(taken["refused"].as_array().unwrap().len(), 1, "{taken}");
    assert_eq!(state(party), "revoked");
}
