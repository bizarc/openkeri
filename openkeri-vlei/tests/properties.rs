//! What holds for every input: the form of an LEI, and that no changed credential is valid.

mod common;

use std::sync::OnceLock;

use common::*;
use openkeri::acdc::Credential;
use openkeri::said;
use openkeri_vlei::{is_lei, Kind, Outcome};
use proptest::prelude::*;
use serde_json::{json, Value};

/// The check digits of ISO/IEC 7064, MOD 97-10, worked out apart from the crate's own check: the
/// number the characters spell, with 00 after them, taken from 98.
fn with_check_digits(base: &str) -> String {
    let spelled: String = base
        .chars()
        .map(|c| c.to_digit(36).unwrap().to_string())
        .collect();
    let rest = format!("{spelled}00")
        .bytes()
        .fold(0u32, |sum, b| (sum * 10 + u32::from(b - b'0')) % 97);
    format!("{base}{:02}", 98 - rest)
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| World::new(&Plan::default()))
}

/// Any JSON value, and those that mean something in a credential.
fn value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<i64>().prop_map(Value::from),
        any::<String>().prop_map(Value::from),
        prop::sample::select(Kind::ALL.to_vec()).prop_map(|kind| json!(kind.schema())),
        Just(json!([])),
        Just(json!({})),
        Just(json!({ "d": "", "l": "" })),
        prop::sample::select(PLACES.to_vec())
            .prop_map(|place| json!(world().credential(place).said())),
        prop::sample::select(vec!["root", "geda", "qvi", "le", "person"])
            .prop_map(|name| json!(world().party(name).pre)),
    ]
}

/// Every place in a value, as JSON pointers.
fn places(of: &Value, at: &str, found: &mut Vec<String>) {
    let mut under = |key: &str, value: &Value| {
        let at = format!("{at}/{key}");
        found.push(at.clone());
        places(value, &at, found);
    };
    if let Value::Object(map) = of {
        map.iter().for_each(|(key, value)| under(key, value));
    }
}

/// Fills in the digest of each block that has one, so that the change is what is judged and not
/// a digest that no longer holds.
fn sealed(mut sad: Value) -> Option<Credential> {
    for section in ["a", "e", "r"] {
        if let Some(Value::Object(block)) = sad.get(section) {
            if block.contains_key("d") {
                sad[section] = Value::Object(said::saidify(block, &["d"]).ok()?);
            }
        }
    }
    let sad = said::saidify(sad.as_object()?, &["d"]).ok()?;
    Credential::parse(&said::serialize(&sad)).ok()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..Default::default() })]

    #[test]
    fn an_lei_has_the_check_digits_of_the_standard(base in "[0-9A-Z]{18}") {
        prop_assert!(is_lei(&with_check_digits(&base)));
    }

    /// One digit for another, one letter for another, or two neighbors of one kind exchanged,
    /// never leaves an LEI. A letter counts as two digits, so the method does not promise to
    /// find every digit written for a letter, or a digit and a letter exchanged.
    #[test]
    fn a_changed_lei_is_none(base in "[0-9A-Z]{18}", at in 0usize..20, to in "[0-9A-Z]") {
        let lei = with_check_digits(&base);
        let digit = |text: &str, at: usize| text.as_bytes()[at].is_ascii_digit();
        if digit(&lei, at) == digit(&to, 0) {
            let mut changed = lei.clone();
            changed.replace_range(at..=at, &to);
            prop_assert_eq!(is_lei(&changed), changed == lei);
        }
        if at < 19 && digit(&lei, at) == digit(&lei, at + 1) {
            let mut swapped = lei.clone().into_bytes();
            swapped.swap(at, at + 1);
            let swapped = String::from_utf8(swapped).unwrap();
            prop_assert_eq!(is_lei(&swapped), swapped == lei);
        }
    }

    #[test]
    fn any_text_is_judged_as_an_lei(text in any::<String>()) {
        let _ = is_lei(&text);
    }

    /// A credential with any one value replaced, its digests made again, is read or refused, and
    /// never valid: its issuer did not issue it. A refusal always names a rule.
    #[test]
    fn a_changed_credential_is_never_valid(
        place in prop::sample::select(PLACES.to_vec()),
        pick in any::<prop::sample::Index>(),
        to in value(),
        remove in any::<bool>(),
    ) {
        let world = world();
        let made = world.credential(place);
        let mut sad = Value::Object(made.sad.clone());
        let mut all = Vec::new();
        places(&sad, "", &mut all);
        let at = pick.get(&all);
        let (above, key) = at.rsplit_once('/').unwrap();
        let map = sad.pointer_mut(above).unwrap().as_object_mut().unwrap();
        if remove {
            map.shift_remove(key);
        } else {
            map.insert(key.into(), to);
        }
        if let Some(changed) = sealed(sad) {
            let verdict = world.judge_asked(&changed, &world.policy(), None);
            prop_assert_eq!(verdict.ok, changed.said() == made.said(), "{}", at);
            if !verdict.ok {
                prop_assert!(verdict.first_failure().is_some());
                prop_assert!(verdict.facts.is_none());
            }
            let failed = |c: &openkeri_vlei::Check| c.outcome == Outcome::Failed;
            let unreached = verdict.checks.iter().any(|c| c.outcome == Outcome::NotReached);
            prop_assert!(!unreached || verdict.checks.iter().any(failed));
        }
    }
}
