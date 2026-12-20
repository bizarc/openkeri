//! A refusal test for each check of `tel` that no other test reaches (test plan 3.1): the terms of
//! keripy's version 1 registry events, the backers' signatures on them, the order of a
//! credential's events, and the records a store holds of them. Each test breaks one rule and
//! expects that rule's error; a few take a path no other test takes and say what it gives.

use openkeri::event::{incept, interact, seal, Event, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::said::{self, Sad};
use openkeri::store::{self, Change, Memory, Store};
use openkeri::tel::{self, Outcome, Registries, Wait};
use serde_json::json;

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
const OTHER_NONCE: &str = "AAxfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
const CREDENTIAL: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";
const OTHER_CREDENTIAL: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn backer(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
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

/// An event with its fields changed after it was written, its digest made again over `labels`.
fn edited(event: &Event, labels: &[&str], edit: impl FnOnce(&mut Sad)) -> Event {
    let mut ked = event.ked.clone();
    edit(&mut ked);
    Event::from_sad(said::saidify(&ked, labels).unwrap()).unwrap()
}

/// An issuer with key 1 whose log anchors registry events, one interaction event at a time.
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

    fn anchor(&mut self, event: &Event) {
        let data = vec![seal(event.pre(), event.sn().unwrap(), event.said())];
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(ixn);
    }
}

/// An issuer and a registry with no backers that it incepted and anchored, taken in.
fn plain() -> (Issuer, Registries, Event) {
    let mut issuer = Issuer::new();
    let vcp = tel::registry_incept(&issuer.pre, NONCE).unwrap();
    issuer.anchor(&vcp);
    let mut registries = Registries::new();
    registries.process(vcp.clone(), &issuer.log).unwrap();
    (issuer, registries, vcp)
}

/// The same, with the credential issued and anchored.
fn issued() -> (Issuer, Registries, Event, Event) {
    let (mut issuer, mut registries, vcp) = plain();
    let iss = tel::issue(CREDENTIAL, vcp.pre(), DT).unwrap();
    issuer.anchor(&iss);
    registries.process(iss.clone(), &issuer.log).unwrap();
    (issuer, registries, vcp, iss)
}

/// A registry event with the signatures of these backers, each at its place.
fn backed(event: &Event, by: &[(u8, u32)]) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.witness_signatures = by
        .iter()
        .map(|(n, index)| backer(*n).sign_indexed(&event.raw, *index))
        .collect();
    message
}

fn receipt(event: &Event, n: u8) -> (String, Vec<u8>) {
    (backer(n).public_key(), backer(n).sign(&event.raw))
}

/// An issuer and the inception of a registry with backers 0 and 1, threshold `threshold`,
/// anchored and not yet taken in.
fn backed_registry(threshold: u64) -> (Issuer, Event) {
    let mut issuer = Issuer::new();
    let backers = [backer(0).public_key(), backer(1).public_key()];
    let vcp = tel::registry_incept_backed(&issuer.pre, NONCE, &backers, Some(threshold)).unwrap();
    issuer.anchor(&vcp);
    (issuer, vcp)
}

fn stored(id: &str, order: u128, event: &Event) -> Change {
    Change::put(
        "tel.event",
        store::key(&[id, &store::number(order)]),
        Message::new(event.clone(), vec![]).encode_bytes().unwrap(),
    )
}

// The builders.

#[test]
fn a_backer_cut_twice_is_refused() {
    let b = backer(0).public_key();
    refused(
        tel::registry_rotate(
            CREDENTIAL,
            CREDENTIAL,
            1,
            std::slice::from_ref(&b),
            &[b.clone(), b.clone()],
            &[],
            None,
        ),
        "a backer is cut or added twice",
    );
}

#[test]
fn a_backer_added_twice_is_refused() {
    let b = backer(0).public_key();
    refused(
        tel::registry_rotate(CREDENTIAL, CREDENTIAL, 1, &[], &[], &[b.clone(), b], None),
        "a backer is cut or added twice",
    );
}

#[test]
fn a_backer_cut_and_added_at_once_is_refused() {
    let b = backer(0).public_key();
    refused(
        tel::registry_rotate(
            CREDENTIAL,
            CREDENTIAL,
            1,
            std::slice::from_ref(&b),
            std::slice::from_ref(&b),
            std::slice::from_ref(&b),
            None,
        ),
        "is added and is a backer already, or is cut",
    );
}

// The backers' signatures.

#[test]
fn a_backers_signature_given_twice_counts_once() {
    let (issuer, vcp) = backed_registry(1);
    let mut registries = Registries::new();
    registries
        .process_message(&backed(&vcp, &[(0, 0), (0, 0)]), &issuer.log)
        .unwrap();
    let held = registries.registry(vcp.pre(), &issuer.log).unwrap();
    assert_eq!(held.management()[0].signatures.len(), 1);
}

#[test]
fn a_receipt_that_does_not_verify_is_refused() {
    // Backer 0's key, with backer 1's signature.
    let (issuer, vcp) = backed_registry(1);
    let mut message = backed(&vcp, &[(0, 0)]);
    message.receipts = vec![(backer(0).public_key(), backer(1).sign(&vcp.raw))];
    refused(
        Registries::new().process_message(&message, &issuer.log),
        "does not verify",
    );
}

#[test]
fn a_receipt_by_a_key_that_is_not_a_backer_counts_for_nothing() {
    // Backer 2 is not in the list, so its receipt does not reach a threshold of 2.
    let (issuer, vcp) = backed_registry(2);
    let mut message = backed(&vcp, &[(0, 0)]);
    message.receipts = vec![receipt(&vcp, 2)];
    refused(
        Registries::new().process_message(&message, &issuer.log),
        "needs the signatures of 2 backers and has 1",
    );
}

#[test]
fn copies_of_a_waiting_event_add_only_signatures_it_does_not_hold() {
    let (issuer, vcp) = backed_registry(2);
    let mut registries = Registries::new();
    let first = backed(&vcp, &[(0, 0)]);
    assert_eq!(
        registries.receive(first, &issuer.log).unwrap(),
        Outcome::Waits(Wait::Backers)
    );
    // The same signature again, and a new receipt by a key that is not a backer.
    let mut second = backed(&vcp, &[(0, 0)]);
    second.receipts = vec![receipt(&vcp, 2)];
    assert_eq!(
        registries.receive(second, &issuer.log).unwrap(),
        Outcome::Waits(Wait::Backers)
    );
    // That receipt again, and backer 1's signature, which reaches the threshold.
    let mut third = backed(&vcp, &[(1, 1)]);
    third.receipts = vec![receipt(&vcp, 2)];
    assert_eq!(
        registries.receive(third, &issuer.log).unwrap(),
        Outcome::Accepted
    );
    let held = registries.registry(vcp.pre(), &issuer.log).unwrap();
    assert_eq!(held.management()[0].signatures.len(), 2);
}

// Inceptions and rotations.

#[test]
fn a_registry_inception_at_another_sequence_number_is_refused() {
    let (issuer, vcp) = {
        let mut issuer = Issuer::new();
        let vcp = tel::registry_incept(&issuer.pre, NONCE).unwrap();
        let vcp = edited(&vcp, &["d", "i"], |ked| {
            ked.insert("s".into(), json!("1"));
        });
        issuer.anchor(&vcp);
        (issuer, vcp)
    };
    refused(
        Registries::new().process(vcp, &issuer.log),
        "a registry inception is its own digest at sequence number 0",
    );
}

#[test]
fn a_registry_inception_that_is_not_its_own_digest_is_refused() {
    let issuer = Issuer::new();
    let vcp = tel::registry_incept(&issuer.pre, NONCE).unwrap();
    let vcp = edited(&vcp, &["d"], |ked| {
        ked.insert("i".into(), json!(CREDENTIAL));
    });
    refused(
        Registries::new().process(vcp, &issuer.log),
        "a registry inception is its own digest at sequence number 0",
    );
}

#[test]
fn a_registry_that_states_nb_and_lists_backers_is_refused() {
    let issuer = Issuer::new();
    let backers = [backer(0).public_key()];
    let vcp = tel::registry_incept_backed(&issuer.pre, NONCE, &backers, Some(1)).unwrap();
    let vcp = edited(&vcp, &["d", "i"], |ked| {
        ked.insert("c".into(), json!(["NB"]));
    });
    refused(
        Registries::new().process(vcp, &issuer.log),
        "a registry that states 'NB' lists no backers",
    );
}

#[test]
fn a_rotation_of_a_registry_not_held_is_refused() {
    let vrt = tel::registry_rotate(CREDENTIAL, CREDENTIAL, 1, &[], &[], &[], None).unwrap();
    refused(
        Registries::new().process(vrt, &Log::new()),
        &format!("the registry {CREDENTIAL} is not held"),
    );
}

// Issuances and revocations.

#[test]
fn a_backed_issuance_whose_registry_anchor_is_not_a_map_is_refused() {
    let (issuer, vcp) = backed_registry(1);
    let bis = tel::backed_issue(CREDENTIAL, vcp.pre(), 0, vcp.said(), DT).unwrap();
    let bis = edited(&bis, &["d"], |ked| {
        ked.insert("ra".into(), json!("x"));
    });
    refused(
        Registries::new().process(bis, &issuer.log),
        "the event has no registry anchor 'ra'",
    );
}

#[test]
fn an_issuance_whose_vi_is_not_a_digest_is_refused() {
    let (issuer, mut registries, vcp) = plain();
    let iss = tel::issue(CREDENTIAL, vcp.pre(), DT).unwrap();
    let iis = tel::with_digest(&iss, CREDENTIAL).unwrap();
    let iis = edited(&iis, &["d"], |ked| {
        ked.insert("vi".into(), json!("not a digest"));
    });
    refused(
        registries.process(iis, &issuer.log),
        "'vi' holds the digest of the credential",
    );
}

#[test]
fn an_issuance_at_sequence_number_1_is_refused() {
    let (issuer, mut registries, vcp) = plain();
    let iss = tel::issue(CREDENTIAL, vcp.pre(), DT).unwrap();
    let iss = edited(&iss, &["d"], |ked| {
        ked.insert("s".into(), json!("1"));
    });
    refused(
        registries.process(iss, &issuer.log),
        "the issuance is not at sequence number 0",
    );
}

#[test]
fn a_revocation_at_sequence_number_2_is_refused() {
    let (issuer, mut registries, vcp, iss) = issued();
    let rev = tel::revoke(CREDENTIAL, vcp.pre(), iss.said(), DT).unwrap();
    let rev = edited(&rev, &["d"], |ked| {
        ked.insert("s".into(), json!("2"));
    });
    refused(
        registries.process(rev, &issuer.log),
        "a revocation follows the credential's issuance, names it as prior, and happens once",
    );
}

#[test]
fn a_revocation_that_names_another_prior_is_refused() {
    let (issuer, mut registries, vcp, _) = issued();
    let rev = tel::revoke(CREDENTIAL, vcp.pre(), OTHER_CREDENTIAL, DT).unwrap();
    refused(
        registries.process(rev, &issuer.log),
        "a revocation follows the credential's issuance, names it as prior, and happens once",
    );
}

#[test]
fn a_replay_of_one_credential_leaves_out_the_others() {
    let (mut issuer, mut registries, vcp, iss) = issued();
    let other = tel::issue(OTHER_CREDENTIAL, vcp.pre(), DT).unwrap();
    issuer.anchor(&other);
    registries.process(other, &issuer.log).unwrap();
    let replay = registries.replay(vcp.pre(), Some(CREDENTIAL), &issuer.log);
    let saids: Vec<&str> = replay.iter().map(|m| m.event.said()).collect();
    assert_eq!(saids, vec![vcp.said(), iss.said()]);
}

// The store.

#[test]
fn a_stored_record_with_no_place_is_passed_over_when_read_through_the_store() {
    // `open_through` names a registry by the first part of a key and reads back its records
    // under that name and a place: a key of one part is no record of it. `open` refuses the
    // same store. That the two differ is an open finding: what to do about it is a design
    // decision.
    let (issuer, _, vcp) = plain();
    let mut store = Memory::new();
    store
        .apply(&[
            stored(vcp.pre(), 0, &vcp),
            Change::put(
                "tel.event",
                store::key(&["stray"]),
                Message::new(vcp.clone(), vec![]).encode_bytes().unwrap(),
            ),
        ])
        .unwrap();
    let through = Registries::open_through(&store, &issuer.log, 4).unwrap();
    assert!(through.registry(vcp.pre(), &issuer.log).is_some());
    assert!(through.registry("stray", &issuer.log).is_none());
    refused(
        Registries::open(&store, &issuer.log),
        "a stored registry event is under its registry and its place",
    );
}

#[test]
fn a_stored_inception_of_another_registry_under_a_registrys_name_is_refused() {
    let (mut issuer, _, vcp) = plain();
    let other = tel::registry_incept(&issuer.pre, OTHER_NONCE).unwrap();
    issuer.anchor(&other);
    let mut store = Memory::new();
    store
        .apply(&[stored(vcp.pre(), 0, &vcp), stored(vcp.pre(), 1, &other)])
        .unwrap();
    refused(
        Registries::open_through(&store, &issuer.log, 4),
        "the store holds events of another registry under",
    );
}

#[test]
fn stored_records_under_a_registrys_name_that_hold_no_inception_of_it_are_refused() {
    let (mut issuer, _, vcp) = plain();
    let other = tel::registry_incept(&issuer.pre, OTHER_NONCE).unwrap();
    issuer.anchor(&other);
    let mut store = Memory::new();
    store.apply(&[stored(vcp.pre(), 0, &other)]).unwrap();
    refused(
        Registries::open_through(&store, &issuer.log, 4),
        "the store holds no inception of the registry",
    );
}

#[test]
fn a_registry_event_stored_twice_is_refused() {
    let (issuer, _, vcp) = plain();
    let mut store = Memory::new();
    store
        .apply(&[stored(vcp.pre(), 0, &vcp), stored(vcp.pre(), 1, &vcp)])
        .unwrap();
    refused(
        Registries::open(&store, &issuer.log),
        "the store holds the registry event",
    );
    refused(Registries::open(&store, &issuer.log), "twice");
}

// The branches of `tel` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/tel.rs` at that time).
//
// - `incept`, another inception held under the same identifier (756): an inception's
//   identifier is its own digest (checked at 740), so a second inception with that identifier
//   would be the same event, short of a collision of the digest.
