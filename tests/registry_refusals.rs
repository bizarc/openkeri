//! A refusal test for each check of `registry` that no other test reaches (test plan 3.1): the
//! events of the specification's registry, its blinded blocks and typed media values, the order
//! events are taken in, and the records a store holds of them. Each test breaks one rule and
//! expects that rule's error.

use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::merkle;
use openkeri::registry::{self, Blinded, Registries, Transaction, TypedMedia};
use openkeri::said::{Kind, Sad, Version};
use openkeri::salt::Tier;
use openkeri::store::{self, Change, Memory, Store, Stored};
use serde_json::{json, Value};

const NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdh";
const OTHER_NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdi";
const DT: &str = "2026-12-06T10:00:00.000000+00:00";
const DIGEST: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
/// The primitive that stands for empty text.
const EMPTY: &str = "1AAP";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn refused<T: std::fmt::Debug>(result: openkeri::error::Result<T>, expected: &str) {
    match result {
        Err(e) => assert!(
            e.0.contains(expected),
            "expected '{expected}', got '{}'",
            e.0
        ),
        Ok(value) => panic!("expected '{expected}', got {value:?}"),
    }
}

fn json() -> Format {
    Format::v2(Kind::Json)
}

/// An issuer with key 1 whose log anchors what it is given, one interaction event at a time.
struct Issuer {
    log: Log,
    pre: String,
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
            sn: 0,
            prior: icp.said().into(),
        };
        issuer.accept(icp);
        issuer
    }

    fn accept(&mut self, event: Event) {
        let signature = signer(1).sign_indexed(&event.raw, 0);
        self.log
            .process(Message::new(event, vec![signature]))
            .unwrap();
    }

    fn anchor(&mut self, event: &Transaction) {
        let ixn = interact(
            &self.pre,
            self.sn + 1,
            &self.prior,
            vec![event.anchor().unwrap()],
        )
        .unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(ixn);
    }

    /// A registry incepted with `nonce` and anchored.
    fn registry(&mut self, nonce: &str) -> Transaction {
        let rip = registry::incept(&self.pre, nonce, DT, json()).unwrap();
        self.anchor(&rip);
        rip
    }
}

/// An issuer, its registry taken in, and the registry's inception.
fn held() -> (Issuer, Registries, Transaction) {
    let mut issuer = Issuer::new();
    let rip = issuer.registry(NONCE);
    let mut registries = Registries::new();
    registries.process(rip.clone(), &issuer.log).unwrap();
    (issuer, registries, rip)
}

/// A field map with its version string stating `size`.
fn sized(mut sad: Sad, size: usize) -> Sad {
    let mut version = Version::parse(sad["v"].as_str().unwrap()).unwrap();
    version.size = size;
    sad.insert("v".into(), Value::String(version.text().unwrap()));
    sad
}

fn record(rd: &str, sn: &str, event: &Transaction) -> Change {
    Change::put(
        "registry.event",
        store::key(&[rd, sn]),
        store::pack(&json!({ "proof": null }), &event.raw),
    )
}

// The events.

#[test]
fn a_registry_in_version_1_is_not_written() {
    refused(
        registry::incept(&signer(1).public_key(), NONCE, DT, Format::V1),
        "written in version 2 of the protocol",
    );
}

#[test]
fn a_registry_event_of_another_protocol_is_refused() {
    let mut sad = registry::incept("x", NONCE, DT, json()).unwrap().sad;
    sad.insert("v".into(), json!("KERICAACAAJSONAAAA."));
    refused(
        Transaction::from_sad(sad),
        "a registry event states the ACDC protocol, version 2",
    );
}

#[test]
fn a_registry_event_in_version_1_is_refused() {
    let mut sad = registry::incept("x", NONCE, DT, json()).unwrap().sad;
    sad.insert("v".into(), json!("ACDC10JSON000000_"));
    refused(
        Transaction::from_sad(sad),
        "a registry event states the ACDC protocol, version 2",
    );
}

#[test]
fn a_registry_event_at_another_size_is_refused() {
    let rip = registry::incept("x", NONCE, DT, json()).unwrap();
    refused(
        Transaction::from_sad(sized(rip.sad, rip.raw.len() + 1)),
        "the version string says",
    );
}

#[test]
fn an_update_at_sequence_number_0_is_refused() {
    refused(
        registry::update(DIGEST, 0, DIGEST, DT, DIGEST, "issued", json()),
        "only the inception of a registry has the sequence number 0",
    );
}

#[test]
fn a_registry_event_not_in_compact_json_is_refused() {
    // The size the version string states is the compact one; the bytes have a space more.
    let rip = registry::incept("x", NONCE, DT, json()).unwrap();
    let text = String::from_utf8(rip.raw).unwrap();
    refused(
        Transaction::parse(&text.replacen("\",\"", "\", \"", 1)),
        "the registry event's bytes are not its serialization in field order",
    );
}

// Blinded blocks.

#[test]
fn a_blinded_block_whose_nonce_is_more_than_one_primitive_is_refused() {
    refused(
        Blinded::new(&format!("{NONCE}AAAA"), DIGEST, "issued"),
        "is not one whole primitive",
    );
}

#[test]
fn an_empty_group_of_blinded_blocks_is_refused() {
    refused(
        Blinded::attach(&[]),
        "a group of blinded blocks holds at least one",
    );
}

#[test]
fn blinded_blocks_under_another_count_code_are_refused() {
    let text = format!("{}{DIGEST}", openkeri::cesr::counter('c', 11).unwrap());
    refused(
        Blinded::read(&text),
        "blinded blocks are attached under '-a'",
    );
}

#[test]
fn a_group_of_blinded_blocks_that_runs_past_the_text_is_refused() {
    let text = openkeri::cesr::counter('a', 1).unwrap();
    refused(Blinded::read(&text), "runs past the end of the text");
}

#[test]
fn text_after_a_group_of_blinded_blocks_is_refused() {
    let text = openkeri::cesr::counter('a', 0).unwrap() + EMPTY;
    refused(Blinded::read(&text), "there is text after the group");
}

#[test]
fn a_blinded_block_whose_state_is_not_text_is_refused() {
    // The digest, an empty nonce, an empty credential, and a digest where the state goes.
    let body = format!("{DIGEST}{EMPTY}{EMPTY}{DIGEST}");
    let text = openkeri::cesr::counter('a', body.len() / 4).unwrap() + &body;
    refused(Blinded::read(&text), "the state in a blinded block is text");
}

// Typed media values.

#[test]
fn typed_media_values_under_another_count_code_are_refused() {
    let block = Blinded::new(NONCE, DIGEST, "issued").unwrap();
    refused(
        TypedMedia::read(&block.attachment().unwrap()),
        "typed media values are attached under '-c'",
    );
}

#[test]
fn a_group_of_typed_media_values_that_is_not_the_whole_text_is_refused() {
    let block = TypedMedia::new(NONCE, "application/json", "{}").unwrap();
    let text = TypedMedia::attach(&[block]).unwrap() + EMPTY;
    refused(
        TypedMedia::read(&text),
        "the group of typed media values is not the whole of the text",
    );
}

#[test]
fn a_typed_media_value_whose_media_type_is_not_text_is_refused() {
    let body = format!("{DIGEST}{EMPTY}{DIGEST}{EMPTY}");
    let text = openkeri::cesr::counter('c', body.len() / 4).unwrap() + &body;
    refused(
        TypedMedia::read(&text),
        "the media type and the value of a typed media value are text",
    );
}

// Taking events in.

fn proof() -> Value {
    merkle::proof("E", &[DIGEST, NONCE], 0).unwrap().to_json()
}

#[test]
fn a_proof_offered_again_when_the_waiting_proofs_are_full_is_kept_in_its_place() {
    // The limit refuses a new place; a proof for a place already waiting replaces it.
    let log = Log::new();
    let mut registries = Registries::new();
    let full: serde_json::Map<String, Value> = (0..registry::WAITING_PROOFS)
        .map(|sn| (format!("{sn:x}"), proof()))
        .collect();
    assert_eq!(
        registries
            .offer_proofs(DIGEST, &Value::Object(full), &log)
            .unwrap(),
        registry::WAITING_PROOFS
    );
    assert_eq!(
        registries
            .offer_proofs(DIGEST, &json!({ "1": proof() }), &log)
            .unwrap(),
        1
    );
    refused(
        registries.offer_proofs(
            DIGEST,
            &json!({ format!("{:x}", registry::WAITING_PROOFS): proof() }),
            &log,
        ),
        "proofs already wait for their events",
    );
}

#[test]
fn an_update_of_a_registry_not_held_is_refused() {
    let upd = registry::update(DIGEST, 1, DIGEST, DT, DIGEST, "issued", json()).unwrap();
    refused(
        Registries::new().process(upd, &Log::new()),
        &format!("the registry {DIGEST} is not held"),
    );
}

#[test]
fn an_update_whose_prior_is_not_the_event_before_it_is_refused() {
    // The next sequence number, anchored, but naming another event as prior.
    let (mut issuer, mut registries, rip) = held();
    let upd = registry::update(rip.said(), 1, DIGEST, DT, DIGEST, "issued", json()).unwrap();
    issuer.anchor(&upd);
    refused(
        registries.process(upd, &issuer.log),
        "a registry event follows the one before it",
    );
}

#[test]
fn a_disclosed_block_whose_digest_does_not_hold_is_refused() {
    let (issuer, mut registries, rip) = held();
    let mut block = Blinded::new(NONCE, DIGEST, "issued").unwrap();
    block.ts = "revoked".into();
    refused(
        registries.disclose(rip.said(), block, &issuer.log),
        "the digest of the blinded block is not the digest of the block",
    );
}

#[test]
fn a_salt_is_not_tried_against_a_registry_not_held() {
    refused(
        Registries::new().disclose_with_salt(
            DIGEST,
            b"acdcspecworkexam",
            Tier::Low,
            &[],
            &[],
            None,
            &Log::new(),
        ),
        &format!("the registry {DIGEST} is not held"),
    );
}

// The store.

#[test]
fn a_stored_event_under_another_sequence_number_is_refused() {
    let (mut issuer, mut registries, rip) = held();
    let upd = registry::update(rip.said(), 1, rip.said(), DT, DIGEST, "issued", json()).unwrap();
    issuer.anchor(&upd);
    registries.process(upd.clone(), &issuer.log).unwrap();
    let mut store = Memory::new();
    store
        .apply(&[
            record(rip.said(), &store::number(0), &rip),
            record(rip.said(), &store::number(5), &upd),
        ])
        .unwrap();
    refused(
        Registries::open(&store, &issuer.log),
        "under a key that is not its place",
    );
}

#[test]
fn a_stored_inception_of_another_registry_under_a_registrys_name_is_refused() {
    // Two keys of the one registry read as sequence number 0: "0" and "00". The second holds
    // the inception of another registry, so the first registry's records hold two registries.
    let mut issuer = Issuer::new();
    let rip = issuer.registry(NONCE);
    let other = issuer.registry(OTHER_NONCE);
    let mut store = Memory::new();
    store
        .apply(&[
            record(rip.said(), "0", &rip),
            record(rip.said(), "00", &other),
        ])
        .unwrap();
    refused(
        Registries::open_through(&store, &issuer.log, 4),
        "the store holds events of another registry under",
    );
}

#[test]
fn a_stored_record_with_no_sequence_number_is_passed_over_when_read_through_the_store() {
    // `open_through` names a registry by the first part of a key, and reads back its records
    // under that name and a sequence number: a key of one part is no record of it. `open`
    // refuses the same store. That the two differ is an open finding: what to do about it is a
    // design decision.
    let (issuer, registries, rip) = held();
    let (_, mut store) = Stored::new(registries, Memory::new()).unwrap().into_parts();
    store
        .apply(&[Change::put(
            "registry.event",
            store::key(&["stray"]),
            store::pack(&json!({ "proof": null }), &rip.raw),
        )])
        .unwrap();
    let through = Registries::open_through(&store, &issuer.log, 4).unwrap();
    assert!(through.registry(rip.said(), &issuer.log).is_some());
    assert!(through.registry("stray", &issuer.log).is_none());
    refused(
        Registries::open(&store, &issuer.log),
        "a registry event of the store has a key of two parts",
    );
}

// The branches of `registry` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/registry.rs` at that time).
//
// - `changes`, a touched registry no longer in memory (919), or a touched place with no event
//   (922), or a touched block no longer held (936): a place is touched only after its event is
//   pushed, and a block only after it is held, and `trim` keeps in memory every registry that
//   owes the store a write.
