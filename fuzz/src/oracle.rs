//! The checks that make a "never accepts" target: what a log, a registry or a store holds after
//! taking changed input is compared with the world it was made from, by counting signatures
//! again here, apart from the code under test.

use openkeri::cesr::IndexedSignature;
use openkeri::event::Message;
use openkeri::kel::Log;
use openkeri::keys;
use openkeri::tel::Registries;

use crate::world::{Expected, World};

fn verifies(key: &str, raw: &[u8], signature: &[u8]) -> bool {
    matches!(keys::verify(key, raw, signature), Ok(true))
}

/// How many distinct keys of `keys` made a valid signature over `raw` among `signatures`.
pub fn valid_indices(keys: &[String], raw: &[u8], signatures: &[IndexedSignature]) -> usize {
    let mut seen = std::collections::BTreeSet::new();
    for s in signatures {
        if let Some(key) = keys.get(s.index as usize) {
            if verifies(key, raw, &s.raw) {
                seen.insert(s.index);
            }
        }
    }
    seen.len()
}

/// How many distinct witnesses of `expected` receipted the message validly, by index or by key.
fn valid_witnesses(expected: &Expected, message: &Message) -> usize {
    let raw = &message.event.raw;
    let mut seen = std::collections::BTreeSet::new();
    for s in &message.witness_signatures {
        if let Some(key) = expected.witnesses.get(s.index as usize) {
            if verifies(key, raw, &s.raw) {
                seen.insert(key.clone());
            }
        }
    }
    for (key, signature) in &message.receipts {
        if expected.witnesses.contains(key) && verifies(key, raw, signature) {
            seen.insert(key.clone());
        }
    }
    seen.len()
}

/// Every event a log holds as accepted, or as a valid fork or superseded event, must be an event
/// of the world, byte for byte; every accepted one must carry enough valid signatures of the
/// keys that sign it and enough valid witness receipts. Anything else is an accepted forgery.
pub fn log_holds_only_the_world(log: &Log, world: &World) {
    for pre in log.identifiers() {
        let kel = log.kel(pre).expect("a listed identifier has a log");
        for (accepted, message) in (0u128..).zip(kel.messages()) {
            let message = message.expect("a log in memory reads back");
            let event = &message.event;
            let sn = event.sn().expect("an accepted event has a sequence number");
            assert_eq!(sn, accepted, "the log of {pre} skips to {sn}");
            let Some(expected) = world.expected.get(&(pre.clone(), sn)) else {
                panic!("accepted an event the world never made: {pre} at {sn}");
            };
            assert_eq!(
                event.raw, expected.raw,
                "accepted other bytes than the world's event {pre} at {sn}"
            );
            let signed = valid_indices(&expected.keys, &event.raw, &message.signatures);
            assert!(
                signed >= expected.threshold,
                "accepted {pre} at {sn} with {signed} valid signatures where {} are needed",
                expected.threshold
            );
            let receipted = valid_witnesses(expected, &message);
            assert!(
                receipted >= expected.witness_threshold,
                "accepted {pre} at {sn} with {receipted} valid witness receipts where {} are needed",
                expected.witness_threshold
            );
        }
        let forks = kel.forks().expect("a log in memory reads back");
        let superseded = kel.superseded().expect("a log in memory reads back");
        for message in forks.iter().chain(superseded.iter()) {
            let event = &message.event;
            let sn = event.sn().expect("sn");
            let known = world
                .expected
                .get(&(pre.clone(), sn))
                .is_some_and(|e| e.raw == event.raw);
            assert!(
                known,
                "holds as valid an event the world never made: {pre} at {sn}"
            );
        }
        // A delegated identifier's inception stands only on its delegator's seal.
        if *pre == world.d && kel.state().is_some() {
            let delegator = log
                .kel(&world.a)
                .expect("a delegated event is accepted only with its delegator's log");
            let anchoring = delegator
                .event_at(3)
                .expect("a log in memory reads back")
                .expect("the delegator's log reaches the anchoring event");
            assert_eq!(
                anchoring.raw,
                world.expected[&(world.a.clone(), 3)].raw,
                "the delegation stands on another event than the world's anchor"
            );
        }
    }
}

/// Every registry event the registries hold for the world's credentials must be one of the
/// world's, byte for byte.
pub fn registries_hold_only_the_world(registries: &Registries, world: &World) {
    let registry = world.tel[0].pre();
    let Some(held) = registries
        .registry(registry)
        .expect("a registry in memory reads back")
    else {
        return;
    };
    for credential in &world.credentials {
        let history = held
            .history(credential.said())
            .expect("a registry in memory reads back");
        for (event, _) in history {
            assert!(
                world.tel.iter().any(|e| e.raw == event.raw),
                "the registry holds an event the world never made"
            );
        }
    }
}
