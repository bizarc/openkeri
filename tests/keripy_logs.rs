//! Signed messages exactly as keripy wrote them, read and validated by this
//! crate (tests/vectors/keripy_messages.json names their source). The crate
//! holds none of the keys that signed them.

use openkeri::event::Message;
use openkeri::kel::{Log, Outcome};
use openkeri::threshold::Threshold;
use serde_json::Value;

fn messages(name: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(include_str!("vectors/keripy_messages.json")).unwrap();
    v[name]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect()
}

fn one(text: &str) -> Message {
    let mut parsed = Message::parse_stream(text).unwrap();
    assert_eq!(parsed.len(), 1);
    parsed.remove(0)
}

#[test]
fn every_message_reads_and_writes_back_to_the_same_bytes() {
    for name in ["weighted", "delegation", "direct_mode", "messagize"] {
        for text in messages(name) {
            assert_eq!(one(&text).encode().unwrap(), text, "{name}");
        }
    }
    let all = one(&messages("messagize")[3]);
    assert_eq!(
        (
            all.signatures.len(),
            all.witness_signatures.len(),
            all.receipts.len()
        ),
        (1, 1, 1)
    );
}

#[test]
fn a_single_key_log_of_inception_rotation_and_interaction_is_accepted() {
    let mut log = Log::new();
    let outcomes = log
        .process_stream(&messages("direct_mode").concat())
        .unwrap();
    assert_eq!(outcomes, vec![Outcome::Accepted; 3]);
    let pre = log.identifiers().next().unwrap().clone();
    let kel = log.kel(&pre).unwrap();
    assert_eq!(kel.state().unwrap().sn, 2);
    assert_eq!(kel.state().unwrap().last_establishment, 1);
    // The keys at the inception are not the keys after the rotation.
    assert_ne!(
        kel.state_at(0).unwrap().unwrap().keys,
        kel.state_at(1).unwrap().unwrap().keys
    );
    assert_eq!(
        kel.state_at(1).unwrap().unwrap().keys,
        kel.state_at(2).unwrap().unwrap().keys
    );
    // The same stream again changes nothing.
    assert_eq!(
        log.process_stream(&messages("direct_mode").concat())
            .unwrap(),
        vec![Outcome::Duplicate; 3]
    );
}

#[test]
fn a_log_with_weighted_thresholds_is_accepted_through_three_rotations() {
    let mut log = Log::new();
    let outcomes = log.process_stream(&messages("weighted").concat()).unwrap();
    assert_eq!(outcomes, vec![Outcome::Accepted; 5]);
    let pre = log.identifiers().next().unwrap().clone();
    let state = log.kel(&pre).unwrap().state().unwrap().clone();
    assert_eq!(state.sn, 4);
    assert_eq!(state.keys.len(), 5);
    assert!(matches!(&state.threshold, Threshold::Weighted(clauses) if clauses.len() == 2));
}

#[test]
fn a_weighted_log_with_too_few_signatures_is_refused() {
    // Three keys at one half each: one signature is not enough, two are.
    let mut icp = one(&messages("weighted")[0]);
    icp.signatures.truncate(1);
    let refused = Log::new().process(icp.clone()).unwrap_err();
    assert!(refused.0.contains("threshold"), "{refused}");
    let mut two = one(&messages("weighted")[0]);
    two.signatures.truncate(2);
    assert_eq!(Log::new().process(two).unwrap(), Outcome::Accepted);
}

#[test]
fn a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it() {
    let texts = messages("delegation");
    // The delegator's inception, then the delegate's inception before the delegator anchors it.
    let mut log = Log::new();
    log.process(one(&texts[0])).unwrap();
    let early = log.process(one(&texts[2])).unwrap_err();
    assert!(early.0.contains("anchor"), "{early}");

    // In order: delegator inception, anchor, delegated inception, anchor, delegated rotation.
    let mut log = Log::new();
    assert_eq!(
        log.process_stream(&texts.concat()).unwrap(),
        vec![Outcome::Accepted; 5]
    );
    let delegate = one(&texts[2]).event.pre().to_string();
    let delegator = one(&texts[0]).event.pre().to_string();
    let state = log.kel(&delegate).unwrap().state().unwrap().clone();
    assert_eq!(
        (state.sn, state.delegator.as_deref()),
        (1, Some(delegator.as_str()))
    );
    assert_eq!(
        log.kel(&delegator)
            .unwrap()
            .anchor_of(&delegate, 0, one(&texts[2]).event.said())
            .unwrap(),
        Some(1)
    );
}

#[test]
fn a_delegated_log_read_back_from_a_store_checks_its_delegator_read_back_too() {
    use openkeri::store::{Memory, Shared, Stored};
    let texts = messages("delegation");
    let shared = Shared::new(Memory::new());
    let mut stored = Stored::new(Log::new(), shared.clone()).unwrap();
    let outcomes = stored
        .update(|log| log.process_stream(&texts.concat()))
        .unwrap()
        .unwrap();
    assert_eq!(outcomes, vec![Outcome::Accepted; 5]);
    let delegate = one(&texts[2]).event.pre().to_string();
    let delegator = one(&texts[0]).event.pre().to_string();

    // With room for one log in memory, the delegate's log is verified against its delegator's,
    // which is read back from the store for it.
    let log = Log::open_through(&shared, 1).unwrap();
    assert_eq!(log.in_memory(), 1);
    for pre in [&delegate, &delegator] {
        let state = log.kel(pre).unwrap().state().unwrap().clone();
        let whole = stored.held_mut().kel(pre).unwrap().state().unwrap().clone();
        assert_eq!(state, whole);
    }
}

#[test]
fn a_message_with_a_changed_signature_is_refused() {
    let text = &messages("direct_mode")[0];
    let mut message = one(text);
    message.signatures[0].raw[10] ^= 1;
    let refused = Log::new().process(message).unwrap_err();
    assert!(refused.0.contains("does not verify"), "{refused}");
}
