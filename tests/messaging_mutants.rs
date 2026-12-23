//! Tests that kill the mutants of `src/routed.rs`, `src/ipex.rs` and `src/mailbox.rs` that no
//! other test caught (test plan 3.2). Each test holds the code to one behaviour that a mutant of
//! it changes. The mutants no test can catch, because they change nothing a caller can observe,
//! are listed with the reason at the end of the file.

use std::collections::BTreeMap;

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message, Pathed};
use openkeri::ipex::{self, Envelope, Ipex, Issuance};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::{self, Mailbox};
use openkeri::registry;
use openkeri::routed::{self, Checked, Escrow, Exchanges, Heading};
use openkeri::said::{self, Kind, Sad};
use openkeri::seal::Seal;
use openkeri::store::{Memory, Stored};
use openkeri::tel;
use openkeri::verify::Held;
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const T1: &str = "2026-12-06T11:00:00.000000+00:00";
const T2: &str = "2026-12-06T12:00:00.000000+00:00";
const T3: &str = "2026-12-06T13:00:00.000000+00:00";
const NONCE: &str = "0ABrZXJpc3BlY3dvcmtyYXcw";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn map(value: Value) -> Sad {
    value.as_object().unwrap().clone()
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    let error = result.unwrap_err();
    assert!(error.0.contains(words), "{error}");
}

fn authors(checked: Checked) -> Vec<routed::Author> {
    match checked {
        Checked::By(authors) => authors,
        Checked::Waits(reason) => panic!("waits: {reason}"),
    }
}

/// An identifier with one key and no witnesses, and what its controller knows of its log.
struct Party {
    base: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    /// The party, with its inception in `log`.
    fn new(base: u8, log: &mut Log) -> Self {
        let party = Self::unknown(base);
        let icp = party.inception();
        assert_eq!(log.process(party.sign(icp)).unwrap(), Outcome::Accepted);
        party
    }

    /// The party, with nothing of it in any log.
    fn unknown(base: u8) -> Self {
        let icp = Self::inception_of(base);
        Self {
            base,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        }
    }

    fn inception_of(base: u8) -> Event {
        incept(&Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        ))
        .unwrap()
    }

    fn inception(&self) -> Event {
        Self::inception_of(self.base)
    }

    fn key(&self) -> Signer {
        signer(self.base)
    }

    fn sign(&self, event: Event) -> Message {
        let signature = self.key().sign_indexed(&event.raw, 0);
        Message::new(event, vec![signature])
    }

    /// An interaction that anchors `data`; its sequence number.
    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        assert_eq!(log.process(self.sign(ixn)).unwrap(), Outcome::Accepted);
        self.sn
    }

    fn heading<'a>(&'a self, dt: &'a str, route: &'a str) -> Heading<'a> {
        Heading {
            sender: &self.pre,
            dt,
            route,
        }
    }
}

/// The event with one field changed, its size and digest made again, read as an event.
fn reshaped(event: &Event, label: &str, value: Value) -> openkeri::Result<Event> {
    let mut ked = event.ked.clone();
    ked.insert(label.into(), value);
    Event::from_sad(said::saidify(&ked, &["d"])?)
}

fn v2() -> Format {
    Format::v2(Kind::Json)
}

// ---- routed: the fields of a message ----

/// A sender is an identifier: whole CESR primitive. Version 1's exchange may leave its sender
/// empty, as keripy's does; nothing else may, and no version takes other text.
#[test]
fn a_sender_is_an_identifier_or_empty_in_a_version_1_exchange() {
    let exchange = |sender: &str, format: Format| {
        routed::exchange(
            Heading {
                sender,
                dt: T0,
                route: "/hello",
            },
            "",
            None,
            Sad::new(),
            Sad::new(),
            format,
        )
    };
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    exchange(&a.pre, Format::V1).unwrap();
    exchange("", Format::V1).unwrap();
    refused(
        exchange("not an identifier", Format::V1),
        "is an identifier",
    );
    let reply = |sender: &str| {
        routed::reply(
            Heading {
                sender,
                dt: T0,
                route: "/news",
            },
            Sad::new(),
            v2(),
        )
    };
    reply(&a.pre).unwrap();
    refused(reply(""), "is an identifier");
    refused(reply("not an identifier"), "is an identifier");
}

/// A route is a path with no white space in it, and version 2 gives every message one.
#[test]
fn a_route_is_a_path_and_version_2_has_one() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    let reply =
        |route: &str, format: Format| routed::reply(a.heading(T0, route), Sad::new(), format);
    reply("/news", v2()).unwrap();
    refused(reply("/the news", v2()), "is a path");
    refused(reply("/the news", Format::V1), "is a path");
    refused(reply("", v2()), "has a route");
}

/// Version 1 may carry its attributes as a list, as keripy's does; in version 2 they are a field
/// map.
#[test]
fn attributes_are_a_field_map_or_a_version_1_list() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    for (format, holds) in [(Format::V1, true), (v2(), false)] {
        let reply = routed::reply(a.heading(T0, "/news"), Sad::new(), format).unwrap();
        let listed = reshaped(&reply, "a", json!([]));
        assert_eq!(listed.is_ok(), holds, "{format:?}: {listed:?}");
        if !holds {
            refused(listed, "is a field map");
        }
    }
}

/// A version 2 exchange message names its transaction and the message before it by their
/// digests: both, not one of them.
#[test]
fn an_exchange_names_its_transaction_and_prior_by_digests() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    let b = Party::new(11, &mut log);
    let digest = a.prior.clone();
    let exchange = |within: (&str, &str)| {
        routed::exchange(
            a.heading(T0, "/hello"),
            &b.pre,
            Some(within),
            Sad::new(),
            Sad::new(),
            v2(),
        )
    };
    exchange((&digest, &digest)).unwrap();
    refused(exchange((&digest, "not a digest")), "are digests");
    refused(exchange(("not a digest", &digest)), "are digests");
}

// ---- routed: who signed or sealed a message ----

/// A seal triple that names an event of a third log, neither the sender's nor a record of the
/// message, says nothing of the message, though the sender's log anchors that event: the
/// message stands on its signature.
#[test]
fn a_seal_of_another_log_is_not_taken_for_the_senders_seal() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let b = Party::new(11, &mut log);
    let seal = Seal::event(&b.pre, 0, &b.prior).unwrap();
    a.anchor(vec![seal.to_json()], &mut log);
    let reply = routed::reply(a.heading(T0, "/news"), Sad::new(), v2()).unwrap();
    let mut message = a.sign(reply);
    message.seals.push(seal);
    let by = authors(routed::authenticate(&message, &log).unwrap());
    assert_eq!(by.len(), 1);
    assert_eq!(by[0].pre, a.pre);
    assert_eq!(by[0].anchored, None);
}

/// A seal source couple names the sealing event by its digest as well as its place: an event
/// that seals the message but is not the one named is refused.
#[test]
fn a_seal_source_names_the_sealing_event_by_its_digest() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let icp = a.prior.clone();
    let reply = routed::reply(a.heading(T0, "/news"), Sad::new(), v2()).unwrap();
    let sn = a.anchor(
        vec![Seal::digest(reply.said()).unwrap().to_json()],
        &mut log,
    );
    let mut named = Message::new(reply.clone(), vec![]);
    named.seal_source = Some((sn, a.prior.clone()));
    authors(routed::authenticate(&named, &log).unwrap());
    let mut misnamed = Message::new(reply, vec![]);
    misnamed.seal_source = Some((sn, icp));
    refused(routed::authenticate(&misnamed, &log), "does not seal");
}

/// A message that is sealed and signed too has its signatures checked: each verifies, and the
/// signer is listed beside the seal.
#[test]
fn a_sealed_message_that_is_also_signed_has_its_signatures_checked() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let reply = routed::reply(a.heading(T0, "/news"), Sad::new(), v2()).unwrap();
    let sn = a.anchor(
        vec![Seal::digest(reply.said()).unwrap().to_json()],
        &mut log,
    );
    let mut both = a.sign(reply.clone());
    both.seal_source = Some((sn, a.prior.clone()));
    let by = authors(routed::authenticate(&both, &log).unwrap());
    assert_eq!(by.len(), 2);
    assert!(by.iter().all(|author| author.pre == a.pre));
    assert!(by.iter().any(|author| author.anchored.is_none()));
    assert!(by.iter().any(|author| author.anchored == Some((sn, 0))));

    let forged = Message {
        signatures: vec![signer(11).sign_indexed(&reply.raw, 0)],
        ..both.clone()
    };
    refused(routed::authenticate(&forged, &log), "does not verify");

    // A receipt by a key that cannot rotate is checked beside the seal in the same way.
    let key = Signer::from_seed(&[41; 32], false);
    let receipted = Message {
        signatures: vec![],
        receipts: vec![(key.public_key(), key.sign(&reply.raw))],
        ..both.clone()
    };
    let by = authors(routed::authenticate(&receipted, &log).unwrap());
    assert_eq!(by.len(), 2);
    assert!(by.iter().any(|author| author.pre == key.public_key()));
    let bad_receipt = Message {
        signatures: vec![],
        receipts: vec![(key.public_key(), key.sign(b"another message"))],
        ..both
    };
    refused(routed::authenticate(&bad_receipt, &log), "does not verify");
}

// ---- routed: exchange transactions ----

/// A version 2 transaction passes between the two parties of its inception: a message from one
/// of them to a third party is refused.
#[test]
fn a_transaction_message_goes_to_the_other_party() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    let b = Party::new(11, &mut log);
    let c = Party::new(21, &mut log);
    let mut held = Exchanges::new();
    let xip = routed::exchange_incept(
        a.heading(T0, "/hello"),
        &b.pre,
        NONCE,
        Sad::new(),
        Sad::new(),
        v2(),
    )
    .unwrap();
    authors(held.accept(&a.sign(xip.clone()), &log).unwrap());
    let x = xip.said();
    let answer = |to: &Party| {
        routed::exchange(
            b.heading(T1, "/hello"),
            &to.pre,
            Some((x, x)),
            Sad::new(),
            Sad::new(),
            v2(),
        )
        .unwrap()
    };
    refused(held.accept(&b.sign(answer(&c)), &log), "two parties");
    authors(held.accept(&b.sign(answer(&a)), &log).unwrap());
    assert_eq!(held.transaction(x).len(), 2);
}

// ---- routed: the escrow of messages that wait ----

/// A reply by a party whose log is not held: it waits.
fn waiting(n: u8) -> Message {
    let unknown = Party::unknown(n);
    let reply = routed::reply(unknown.heading(T0, "/news"), Sad::new(), v2()).unwrap();
    unknown.sign(reply)
}

/// Each message that waits keeps a place of its own in the store, and a store opened again
/// gives the next message a place after the last: none is written over.
#[test]
fn the_escrow_gives_each_waiting_message_a_place_of_its_own() {
    let log = Log::new();
    let mut escrow = Stored::new(Escrow::new(), Memory::new()).unwrap();
    assert!(escrow.is_empty());
    for n in [1, 11] {
        let checked = escrow.update(|e| e.offer(waiting(n), &log)).unwrap();
        assert!(matches!(checked.unwrap(), Checked::Waits(_)));
    }
    assert!(!escrow.is_empty());
    let (_, store) = escrow.into_parts();
    assert_eq!(Escrow::open(&store).unwrap().len(), 2);

    let mut again = Stored::open(store, |s| Escrow::open(s)).unwrap();
    assert!(!again.is_empty());
    again
        .update(|e| e.offer(waiting(21), &log))
        .unwrap()
        .unwrap();
    let (_, store) = again.into_parts();
    let reopened = Escrow::open(&store).unwrap();
    let senders: Vec<String> = reopened
        .waiting()
        .map(|m| routed::sender(&m.event).to_string())
        .collect();
    let expected: Vec<String> = [1, 11, 21].map(|n| Party::unknown(n).pre).into();
    assert_eq!(senders, expected);
}

// ---- ipex ----

/// An issuer, a holder and a verifier, and a private credential with rules, issued to the
/// holder by a seal of its digest in the issuer's log.
struct Exchange {
    log: Log,
    issuer: Party,
    holder: Party,
    verifier: Party,
    credential: Credential,
}

impl Exchange {
    fn new() -> Self {
        let mut log = Log::new();
        let mut issuer = Party::new(1, &mut log);
        let holder = Party::new(11, &mut log);
        let verifier = Party::new(21, &mut log);
        let credential = credential_as(
            &Terms {
                issuer: issuer.pre.clone(),
                schema: SCHEMA.into(),
                recipient: Some(holder.pre.clone()),
                nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
                dt: T0.into(),
                data: map(json!({ "name": "Sunspot College" })),
                rules: Some(json!({
                    "d": "",
                    "use": { "l": "Not to be passed on without these terms." }
                })),
                ..Terms::default()
            },
            v2(),
        )
        .unwrap();
        issuer.anchor(
            vec![Seal::digest(credential.said()).unwrap().to_json()],
            &mut log,
        );
        Self {
            log,
            issuer,
            holder,
            verifier,
            credential,
        }
    }

    fn envelope<'a>(&self, from: &'a Party, to: &'a Party) -> Envelope<'a> {
        self.envelope_in(from, to, Format::V1)
    }

    fn envelope_in<'a>(&self, from: &'a Party, to: &'a Party, format: Format) -> Envelope<'a> {
        Envelope {
            from: &from.pre,
            to: &to.pre,
            dt: T0,
            note: "",
            format,
            nonce: NONCE,
        }
    }

    /// An `apply` from the verifier to the holder, taken by a new party's exchanges.
    fn applied(&self) -> (Ipex, Event) {
        let apply = ipex::apply(
            &self.envelope(&self.verifier, &self.holder),
            json!(SCHEMA),
            json!([]),
        )
        .unwrap();
        let mut held = Ipex::new();
        held.accept(&self.verifier.sign(apply.clone()), &self.log)
            .unwrap();
        (held, apply)
    }

    /// An `offer` of the credential's metadata form from the holder to `to`, answering `apply`.
    fn offer(&self, to: &Party, apply: &Event) -> Event {
        let metadata = self.credential.metadata(true).unwrap();
        routed::exchange_with(
            self.holder.heading(T0, "/ipex/offer"),
            &to.pre,
            Some(("", apply.said())),
            Sad::new(),
            map(json!({ "m": "" })),
            routed::embed(vec![("acdc", Value::Object(metadata.sad))]).unwrap(),
            Format::V1,
        )
        .unwrap()
    }

    fn verify(&self, held: &Ipex, said: &str) -> openkeri::Result<openkeri::verify::Report> {
        let registries = tel::Registries::new();
        let states = registry::Registries::new();
        let none = |_: &str| None;
        held.verify(
            said,
            &Held {
                log: &self.log,
                registries: &registries,
                states: &states,
                credentials: &none,
                schemas: None,
            },
        )
    }
}

/// A message taken is held, and can be read back by its digest.
#[test]
fn a_message_taken_is_held_by_its_digest() {
    let x = Exchange::new();
    let (held, apply) = x.applied();
    assert_eq!(held.message(apply.said()), Some(&apply));
    assert_eq!(held.message(x.issuer.prior.as_str()), None);
}

/// An answer goes back to the party that sent the message it answers: an `offer` addressed to
/// a third party is refused, in version 1 as in version 2.
#[test]
fn an_answer_is_addressed_to_the_sender_of_what_it_answers() {
    let mut x = Exchange::new();
    let third = Party::new(31, &mut x.log);
    let (mut held, apply) = x.applied();
    refused(
        held.accept(&x.holder.sign(x.offer(&third, &apply)), &x.log),
        "does not answer the party",
    );
    held.accept(&x.holder.sign(x.offer(&x.verifier, &apply)), &x.log)
        .unwrap();

    let apply = ipex::apply(
        &x.envelope_in(&x.verifier, &x.holder, v2()),
        json!(SCHEMA),
        json!([]),
    )
    .unwrap();
    let mut held = Ipex::new();
    held.accept(&x.verifier.sign(apply.clone()), &x.log)
        .unwrap();
    let metadata = x.credential.metadata(true).unwrap();
    let astray = ipex::offer(
        &x.envelope_in(&x.holder, &third, v2()),
        &metadata,
        Some(&apply),
    )
    .unwrap();
    refused(
        held.accept(&x.holder.sign(astray), &x.log),
        "does not answer the party",
    );
}

/// An offer of a metadata credential carries the discloser's commitments only: the
/// discloser's own endorsement of the credential is taken, and a receipt or another party's
/// endorsement of it is refused.
#[test]
fn an_offer_of_metadata_carries_only_the_disclosers_commitments() {
    let x = Exchange::new();
    let on_part = |offer: &Event, by: &Party| {
        let part = Pathed::new("-e-acdc").part(offer).unwrap();
        by.key().sign_indexed(&part, 0)
    };
    let with = |change: &dyn Fn(&Event, &mut Pathed)| {
        let (mut held, apply) = x.applied();
        let offer = x.offer(&x.verifier, &apply);
        let mut message = x.holder.sign(offer.clone());
        let mut pathed = Pathed::new("-e-acdc");
        change(&offer, &mut pathed);
        message.pathed.push(pathed);
        held.accept(&message, &x.log)
    };

    with(&|offer, pathed| {
        pathed.endorsements.push(Endorsement {
            pre: x.holder.pre.clone(),
            at: None,
            signatures: vec![on_part(offer, &x.holder)],
        })
    })
    .unwrap();
    refused(
        with(&|offer, pathed| {
            pathed.endorsements.push(Endorsement {
                pre: x.issuer.pre.clone(),
                at: None,
                signatures: vec![on_part(offer, &x.issuer)],
            })
        }),
        "another's signature",
    );
    refused(
        with(&|offer, pathed| {
            let key = Signer::from_seed(&[41; 32], false);
            let part = Pathed::new("-e-acdc").part(offer).unwrap();
            pathed.receipts.push((key.public_key(), key.sign(&part)));
        }),
        "another's signature",
    );
}

/// A grant fulfils a contingent disclosure that names the credential's attribute section by
/// its digest, whether the credential carries the section in full or as its digest; it does
/// not fulfil one that names something else.
#[test]
fn a_grant_fulfils_a_disclosure_owed_of_its_attributes() {
    let x = Exchange::new();
    let (h, v) = (&x.holder, &x.verifier);
    let attributes = x.credential.sad["a"]["d"].as_str().unwrap().to_string();
    let compact = x.credential.compact().unwrap();
    assert_eq!(compact.sad["a"], json!(attributes));
    for form in [x.credential.clone(), compact] {
        let mut held = Ipex::new();
        held.oblige(&attributes, &h.pre, &v.pre);
        held.oblige(SCHEMA, &h.pre, &v.pre);
        assert!(held.condition_met(&attributes));
        assert!(held.condition_met(SCHEMA));
        assert_eq!(held.outstanding().len(), 2);
        let grant = ipex::grant(&x.envelope(h, v), &form, &Issuance::default(), None).unwrap();
        held.accept(&h.sign(grant.clone()), &x.log).unwrap();
        assert_eq!(
            held.contingent()[0].fulfilled.as_deref(),
            Some(grant.said())
        );
        let outstanding: Vec<&str> = held
            .outstanding()
            .iter()
            .map(|c| c.commitment.as_str())
            .collect();
        assert_eq!(outstanding, [SCHEMA]);
    }
}

/// Proof of issuance is given for a grant only: another message held that carries a
/// credential, an offer, is not a grant.
#[test]
fn proof_of_issuance_is_for_a_grant_only() {
    let x = Exchange::new();
    let (mut held, apply) = x.applied();
    let offer = x.offer(&x.verifier, &apply);
    held.accept(&x.holder.sign(offer.clone()), &x.log).unwrap();
    refused(x.verify(&held, offer.said()), "no grant");
    let agree = ipex::agree(&x.envelope(&x.verifier, &x.holder), &offer).unwrap();
    held.accept(&x.verifier.sign(agree.clone()), &x.log)
        .unwrap();
    let grant = ipex::grant(
        &x.envelope(&x.holder, &x.verifier),
        &x.credential,
        &Issuance::default(),
        Some(&agree),
    )
    .unwrap();
    held.accept(&x.holder.sign(grant.clone()), &x.log).unwrap();
    assert!(x.verify(&held, grant.said()).unwrap().ok);
}

/// A credential with rules, or with none, of the issuer's in the exchange.
fn made(x: &Exchange, rules: Option<Value>, format: Format) -> Credential {
    credential_as(
        &Terms {
            issuer: x.issuer.pre.clone(),
            schema: SCHEMA.into(),
            dt: T0.into(),
            data: map(json!({ "name": "Another College" })),
            rules,
            ..Terms::default()
        },
        format,
    )
    .unwrap()
}

/// The terms are compared by the rule section's digest, in whichever form the section comes:
/// in full or as its digest. A section given by its digest is not the same as no section.
#[test]
fn terms_are_compared_by_the_rule_sections_digest() {
    let x = Exchange::new();
    let bare = made(&x, None, v2());
    let compact = x.credential.compact().unwrap();
    assert!(compact.sad["r"].is_string());
    assert!(ipex::carries_terms(&x.credential, &compact).unwrap());
    assert!(!ipex::carries_terms(&compact, &bare.compact().unwrap()).unwrap());
    assert!(!ipex::carries_terms(&bare, &compact).unwrap());
}

/// An empty rule section carries no terms, whether written as empty text or as an empty block,
/// as the form with fixed fields writes a section the credential does not have.
#[test]
fn an_empty_rule_section_carries_no_terms() {
    let x = Exchange::new();
    let bare = made(&x, None, v2());
    assert!(!bare.sad.contains_key("r"));
    let fixed = bare.fixed().unwrap();
    assert_eq!(fixed.sad["r"], json!({}));
    assert!(ipex::carries_terms(&bare, &fixed).unwrap());
    let mut blank = bare.clone();
    blank.sad.insert("r".into(), json!(""));
    assert!(ipex::carries_terms(&bare, &blank).unwrap());
    assert!(ipex::carries_terms(&fixed, &blank).unwrap());
    assert!(!ipex::carries_terms(&x.credential.fixed().unwrap(), &fixed).unwrap());
}

/// A version 2 rule section is held to the digest of its most compact form, not to the `d` it
/// shows; one with no digest of its own cannot be compared by its digest. Version 1 has no
/// compact form, and its section's digest is its `d`.
#[test]
fn a_version_2_rule_section_is_held_to_its_digest() {
    let x = Exchange::new();
    let mut altered = x.credential.clone();
    let mut rules = altered.sad["r"].as_object().unwrap().clone();
    rules.insert("d".into(), json!(SCHEMA));
    altered.sad.insert("r".into(), Value::Object(rules));
    refused(ipex::carries_terms(&altered, &altered), "digest");

    // Issued without a `d`, the section is given one; two such sections differ by it.
    let given = |text: &str| made(&x, Some(json!({ "use": { "l": text } })), v2());
    let (one, another) = (given("One."), given("Another."));
    assert!(one.sad["r"]["d"].as_str().is_some_and(|d| !d.is_empty()));
    assert!(!ipex::carries_terms(&one, &another).unwrap());
    // One made by hand with no digest of its own cannot be compared by its digest.
    let undigested = |mut credential: Credential| {
        credential.sad["r"].as_object_mut().unwrap().remove("d");
        credential
    };
    refused(
        ipex::carries_terms(&undigested(one), &undigested(another)),
        "no digest of its own",
    );

    let v1 = made(
        &x,
        Some(json!({ "d": "", "use": { "l": "Use it only to decide." } })),
        Format::V1,
    );
    assert!(ipex::carries_terms(&v1, &v1).unwrap());
}

/// A version 2 credential whose rule section is given in full with no digest of its own is
/// refused when it is read.
#[test]
fn a_version_2_rule_section_read_without_its_digest_is_refused() {
    let x = Exchange::new();
    let mut sad = made(&x, Some(json!({ "use": { "l": "One." } })), v2()).sad;
    sad["r"].as_object_mut().unwrap().remove("d");
    let text = serde_json::to_string(&sad).unwrap();
    refused(Credential::parse(&text), "no digest 'd' of its own");
}

// ---- mailbox ----

/// A party whose log anchors two seals, and the seals.
fn anchoring(log: &mut Log) -> (Party, Value, Value) {
    let mut a = Party::new(1, log);
    let one = Seal::digest(&a.prior).unwrap().to_json();
    let two = Seal::digest(&Party::unknown(11).prior).unwrap().to_json();
    a.anchor(vec![one.clone(), two.clone()], log);
    (a, one, two)
}

/// A query that waits is held once: the same asker, log and seal again add nothing, and a query
/// that differs in its asker or its seal is held beside it.
#[test]
fn a_query_that_waits_is_held_once() {
    let mut log = Log::new();
    let (a, one, two) = anchoring(&mut log);
    let answered = |waits: &[(&str, &Value)]| {
        let mut mailbox = Mailbox::new();
        for (asker, seal) in waits {
            mailbox.wait(asker, &a.pre, seal);
        }
        mailbox.answer(&log, &a.pre, T0).unwrap()
    };
    assert_eq!(answered(&[("x", &one), ("x", &one)]), 1);
    assert_eq!(answered(&[("x", &one), ("y", &one)]), 2);
    assert_eq!(answered(&[("x", &one), ("x", &two)]), 2);
}

/// A mailbox holds as many queries that wait as [`mailbox::WAITING`], and drops the oldest past
/// that.
#[test]
fn a_mailbox_holds_up_to_its_limit_of_waiting_queries() {
    let mut log = Log::new();
    let (a, one, _) = anchoring(&mut log);
    let mut mailbox = Mailbox::new();
    for n in 0..=mailbox::WAITING {
        mailbox.wait(&format!("asker {n}"), &a.pre, &one);
    }
    assert_eq!(mailbox.answer(&log, &a.pre, T0).unwrap(), mailbox::WAITING);
    assert_eq!(mailbox.count("asker 0", "/replay").unwrap(), 0);
    assert!(mailbox.count("asker 1", "/replay").unwrap() > 0);
}

/// Each query that waits keeps a place of its own in the store, and a mailbox opened again
/// gives the next one a place after the last: none is written over.
#[test]
fn each_waiting_query_keeps_a_place_of_its_own_in_the_store() {
    let mut log = Log::new();
    let (a, one, _) = anchoring(&mut log);
    let mut stored = Stored::new(Mailbox::new(), Memory::new()).unwrap();
    for asker in ["x", "y"] {
        stored.update(|m| m.wait(asker, &a.pre, &one)).unwrap();
    }
    let (_, store) = stored.into_parts();
    assert_eq!(
        Mailbox::open(&store)
            .unwrap()
            .answer(&log, &a.pre, T0)
            .unwrap(),
        2
    );

    let mut again = Stored::open(store, |s| Mailbox::open(s)).unwrap();
    again.update(|m| m.wait("z", &a.pre, &one)).unwrap();
    let (_, store) = again.into_parts();
    let mut reopened = Mailbox::open(&store).unwrap();
    assert_eq!(reopened.answer(&log, &a.pre, T0).unwrap(), 3);
    for asker in ["x", "y", "z"] {
        assert!(reopened.count(asker, "/replay").unwrap() > 0, "{asker}");
    }
}

/// A message whose time of arrival was not known is given the time of the first trim that finds
/// it, and that time is kept in the store under the message's own place.
#[test]
fn the_time_a_trim_gives_a_message_is_kept_under_its_place() {
    let mut stored = Stored::new(Mailbox::new(), Memory::new()).unwrap();
    stored
        .update(|m| {
            m.put("a", "/receipt", b"first").unwrap();
            m.put("a", "/receipt", b"second").unwrap();
        })
        .unwrap();
    assert_eq!(
        stored.update(|m| m.trim(T1, None, None).unwrap()).unwrap(),
        0
    );
    let (_, store) = stored.into_parts();
    let mut again = Mailbox::open(&store).unwrap();
    assert_eq!(again.trim(T3, Some(T2), None).unwrap(), 2);
    assert_eq!(again.count("a", "/receipt").unwrap(), 0);
}

/// A forwarding message is an exchange message on the route `/fwd`: one on another route is
/// not, nor is a query on that route.
#[test]
fn a_forwarding_message_is_an_exchange_on_the_forward_route() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    let reply = routed::reply(a.heading(T0, "/news"), Sad::new(), Format::V1).unwrap();
    let wrapped = a.sign(reply);
    let forwarding = mailbox::forwarding(&a.pre, T0, "recipient", "/receipt", &wrapped).unwrap();
    let (pre, topic, _) = mailbox::forwarded(&forwarding).unwrap();
    assert_eq!((pre.as_str(), topic.as_str()), ("recipient", "/receipt"));

    let mut q = Sad::new();
    q.insert("pre".into(), json!("recipient"));
    q.insert("topic".into(), json!("receipt"));
    let e = routed::embed(vec![("evt", Value::Object(wrapped.event.ked.clone()))]).unwrap();
    let elsewhere = routed::exchange_with(
        a.heading(T0, "/other"),
        "",
        None,
        q.clone(),
        Sad::new(),
        e,
        Format::V1,
    )
    .unwrap();
    refused(
        mailbox::forwarded(&Message::new(elsewhere, vec![])),
        "not a forwarding message",
    );
    let query = routed::query(a.heading(T0, mailbox::FORWARD), "", q, Format::V1).unwrap();
    refused(
        mailbox::forwarded(&Message::new(query, vec![])),
        "not a forwarding message",
    );
}

/// A mailbox query is a query on the route `mbx`: a query on another route that carries the
/// same fields is not one.
#[test]
fn a_mailbox_query_is_a_query_on_the_mailbox_route() {
    let mut log = Log::new();
    let a = Party::new(1, &mut log);
    let topics = BTreeMap::from([("/receipt".to_string(), 2)]);
    let asking = mailbox::query(&a.pre, T0, &a.pre, "host", &topics).unwrap();
    assert_eq!(mailbox::asked(&asking), Some((a.pre.clone(), topics)));
    let q = asking.ked["q"].as_object().unwrap().clone();
    let other = routed::query(a.heading(T0, "logs"), "", q, Format::V1).unwrap();
    assert_eq!(mailbox::asked(&other), None);
}

// Mutants of src/routed.rs, src/ipex.rs and src/mailbox.rs that no test can catch, and why
// (cargo-mutants 27.1.0, 21 December 2026).
//
// None remain. The one that could not be caught, ipex.rs guard `!step.may_start()` with `false`
// in `build`, came from a check that could never change the result: only `apply`, `offer` and
// `grant` build a message with no prior one, and each may start an exchange. The check was
// removed; `Ipex::accept` still holds a message that is read to the same rule.
