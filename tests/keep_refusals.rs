//! A refusal test for each check of `keep` that no other test reaches (test plan 3.1): a
//! passcode, HKDF, the exit rotation, and the keeper's records. Each test breaks one rule and
//! expects that rule's error; a few take a path no other test takes and say what it gives.

use openkeri::event::{incept, Format, Inception, Message};
use openkeri::keep::{self, Derived, Keeper, Terms, PASSKEY_STEM};
use openkeri::kel::Log;
use openkeri::salt::Tier;
use openkeri::threshold::Threshold;

fn refused<T>(result: openkeri::error::Result<T>, expected: &str) {
    match result {
        Err(e) => assert!(
            e.0.contains(expected),
            "expected '{expected}', got '{}'",
            e.0
        ),
        Ok(_) => panic!("expected '{expected}', got a value"),
    }
}

fn keeper() -> Keeper {
    Keeper::new(None, Tier::Test).unwrap()
}

#[test]
fn a_passcode_whose_21st_byte_is_inside_a_character_is_refused() {
    // Twenty characters, then one of two bytes: the first 21 bytes end inside it.
    let passcode = format!("{}éxyz", "a".repeat(20));
    refused(
        keep::passcode(&passcode, Tier::Test),
        "a passcode has at least 21 characters",
    );
}

#[cfg(feature = "hkdf")]
#[test]
fn hkdf_past_8160_bytes_is_refused() {
    refused(
        keep::hkdf_sha256(&[1; 32], &[], b"info", 255 * 32 + 1),
        "HKDF with SHA-256 gives at most 8160 bytes",
    );
}

#[cfg(feature = "hkdf")]
#[test]
fn an_identifier_with_no_next_keys_has_no_exit_rotation() {
    // An identifier that committed to no next keys can no longer rotate.
    let key = Derived::new(&[7; 32], PASSKEY_STEM).unwrap();
    let signing = key.key(0, 0, true).unwrap();
    let event = incept(&Inception {
        next: vec![],
        next_threshold: Threshold::Simple(0),
        ..Inception::single(&signing.signer.public_key(), "")
    })
    .unwrap();
    let mut log = Log::new();
    log.process(Message::new(
        event.clone(),
        vec![signing.signer.sign_indexed(&event.raw, 0)],
    ))
    .unwrap();
    let state = log.kel(event.pre()).unwrap().state().unwrap().clone();
    refused(
        keep::exit_rotation(&signing, &state, vec![], Threshold::Simple(0), Format::V1),
        "the identifier can no longer rotate",
    );
}

#[test]
fn an_empty_stem_is_the_sequences_number() {
    // A stem given as empty text is no stem: the keys are those of the sequence's number.
    let mut given = keeper();
    let mut none = Keeper::new(None, Tier::Test).unwrap();
    let salt = "0ABhY2Rjc3BlY3dvcmtyYXdh";
    let empty = given
        .incept(&Terms {
            stem: Some(""),
            salt: Some(salt),
            ..Terms::default()
        })
        .unwrap();
    let plain = none
        .incept(&Terms {
            salt: Some(salt),
            ..Terms::default()
        })
        .unwrap();
    assert_eq!(empty.keys, plain.keys);
}

#[test]
fn renaming_an_identifier_to_itself_changes_nothing() {
    let mut keeper = keeper();
    let keys = keeper.incept(&Terms::default()).unwrap();
    keeper.rename(&keys.keys[0], &keys.keys[0]).unwrap();
    assert_eq!(keeper.sign(&keys.keys[0], b"x").unwrap().len(), 1);
}

#[test]
fn renaming_an_identifier_to_one_already_held_is_refused() {
    let mut keeper = keeper();
    let first = keeper.incept(&Terms::default()).unwrap();
    let second = keeper.incept(&Terms::default()).unwrap();
    refused(
        keeper.rename(&first.keys[0], &second.keys[0]),
        "the keeper already holds the identifier",
    );
}

#[test]
fn signing_for_an_identifier_not_held_is_refused() {
    refused(
        keeper().sign("Dnothing", b"x"),
        "the keeper does not hold the identifier Dnothing",
    );
}

#[test]
fn reproducing_the_keys_of_an_identifier_not_held_is_refused() {
    refused(
        keeper().reproduce("Dnothing", 0, 0, 1),
        "the keeper does not hold the identifier Dnothing",
    );
}

// The branches of `keep` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/keep.rs` at that time).
//
// - None: every branch outcome is taken.
