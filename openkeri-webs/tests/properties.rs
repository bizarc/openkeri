//! What holds for every input: an identifier that is read is written back as it came, a
//! document goes to its published form and back, and no changed `did.json` passes for it.

mod common;

use common::*;
use openkeri::endpoint::Endpoints;
use openkeri::kel::KeyState;
use openkeri::threshold::Threshold;
use openkeri_webs::{document, to_web, to_webs, verification_methods, Asked, Did, Held, KeyFormat};
use proptest::prelude::*;
use serde_json::{json, Value};

const AID: &str = "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";

fn label() -> impl Strategy<Value = String> {
    "[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?"
}

fn host() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..4).prop_map(|labels| labels.join("."))
}

fn segment() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_~.-]{1,12}"
}

/// A text near an identifier: a good one with one character changed, added or taken out.
fn near() -> impl Strategy<Value = String> {
    (any::<prop::sample::Index>(), any::<char>(), 0..3u8).prop_map(|(at, c, how)| {
        let good: Vec<char> = format!("did:webs:example.com%3a8080:a:b:{AID}?versionId=1")
            .chars()
            .collect();
        let at = at.index(good.len());
        let mut text = good.clone();
        match how {
            0 => text[at] = c,
            1 => text.insert(at, c),
            _ => {
                text.remove(at);
            }
        }
        text.into_iter().collect()
    })
}

/// The leaves of a value and the maps and lists on the way to them, as JSON pointers.
fn places(of: &Value, at: &str, found: &mut Vec<String>) {
    found.push(at.to_string());
    match of {
        Value::Object(map) => {
            for (name, value) in map {
                places(
                    value,
                    &format!("{at}/{}", name.replace('~', "~0").replace('/', "~1")),
                    found,
                );
            }
        }
        Value::Array(items) => {
            for (i, value) in items.iter().enumerate() {
                places(value, &format!("{at}/{i}"), found);
            }
        }
        _ => {}
    }
}

fn replacement() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        Just(json!("")),
        Just(json!([])),
        Just(json!({})),
        Just(json!(0)),
        Just(json!(format!("did:web:example.com:{AID}"))),
        Just(json!(format!("did:webs:example.com:{AID}"))),
        Just(json!("#DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE")),
        any::<String>().prop_map(Value::from),
    ]
}

/// An identifier with one to three keys under each kind of threshold, and its derived document.
fn derived(keys: usize, kind: u8, extra: bool) -> (Subject, Value) {
    let signers = (0..keys).map(|i| signer(1 + i as u8)).collect();
    let threshold_ = match (kind % 3, keys) {
        (0, _) => Threshold::Simple(1),
        (1, n) => Threshold::Simple(n as u64),
        (_, 1) => threshold(json!(["1"])),
        (_, n) => threshold(json!(vec!["1/2"; n])),
    };
    let s = subject(signers, threshold_);
    let mut aliases = s.aliases();
    if extra {
        aliases.push(format!("did:webs:other.example%3A8443:path:{}", s.pre));
        aliases.push(format!("did:web:other.example%3A8443:path:{}", s.pre));
    }
    let endpoints = Endpoints::new();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    let document = document(&s.did(), &held, None, KeyFormat::JsonWebKey)
        .unwrap()
        .document;
    (s, document)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// No text makes the reader panic, and a text that is read is written back as it came.
    #[test]
    fn a_text_that_is_read_is_written_back(text in prop_oneof![any::<String>(), near()]) {
        if let Ok(did) = Did::parse(&text) {
            prop_assert_eq!(did.to_string(), text.clone());
            prop_assert!(text.is_ascii());
            prop_assert!(did.document_url().starts_with("https://"));
            let (document, stream) = (format!("/{}/did.json", did.aid()), format!("/{}/keri.cesr", did.aid()));
            prop_assert!(did.document_url().ends_with(&document));
            prop_assert!(did.stream_url().ends_with(&stream));
            prop_assert!(did.same_aid(&text) && did.same_aid(&did.web()));
        }
        if let Ok(asked) = Asked::parse(&text) {
            prop_assert!(text.starts_with(asked.did.as_str()));
        }
    }

    /// Every identifier the grammar allows is read, part for part, and its URL is the parts
    /// with `/` between them.
    #[test]
    fn every_identifier_of_the_grammar_is_read(
        host in host(),
        port in prop::option::of(any::<u16>()),
        upper in any::<bool>(),
        path in prop::collection::vec(segment(), 0..4),
        version in prop::option::of(any::<u128>()),
    ) {
        let colon = if upper { "%3A" } else { "%3a" };
        let mut text = format!("did:webs:{host}");
        let mut url = format!("https://{host}");
        if let Some(port) = port {
            text.push_str(&format!("{colon}{port}"));
            url.push_str(&format!(":{port}"));
        }
        for segment in &path {
            text.push_str(&format!(":{segment}"));
            url.push_str(&format!("/{segment}"));
        }
        text.push_str(&format!(":{AID}"));
        let did = Did::parse(&text).unwrap();
        prop_assert_eq!(did.host(), host);
        prop_assert_eq!(did.port(), port);
        prop_assert_eq!(did.path(), &path[..]);
        prop_assert_eq!(did.document_url(), format!("{url}/{AID}/did.json"));
        prop_assert_eq!(did.web(), text.replacen("did:webs:", "did:web:", 1));
        let query = version.map(|v| format!("?versionId={v:x}")).unwrap_or_default();
        let asked = Asked::parse(&format!("{text}{query}")).unwrap();
        prop_assert_eq!(asked.version, version);
        prop_assert_eq!(asked.did, did);
    }

    /// Each weight of a conditional proof, over its threshold, is the weight of the log.
    #[test]
    fn each_weight_over_the_threshold_is_the_weight_of_the_log(
        weights in prop::collection::vec((1..40u64, 1..40u64), 1..5),
    ) {
        let mut weights: Vec<(u64, u64)> = weights.into_iter().map(|(a, b)| (a.min(b), a.max(b))).collect();
        // A clause holds only where its weights reach one.
        weights[0] = (1, 1);
        let text: Vec<String> = weights.iter().map(|(n, d)| format!("{n}/{d}")).collect();
        let keys = ["DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE"; 4];
        let state = KeyState {
            pre: AID.into(), sn: 0, said: AID.into(),
            keys: keys[..weights.len()].iter().map(|k| k.to_string()).collect(),
            threshold: threshold(json!(text)),
            next: vec![], next_threshold: Threshold::Simple(0),
            witnesses: vec![], witness_threshold: 0, last_establishment: 0,
            delegator: None, config: vec![], registrar_backers: false,
        };
        let did = Did::parse(&format!("did:webs:example.com:{AID}")).unwrap();
        let methods = verification_methods(&did, &state, KeyFormat::CesrKey).unwrap();
        let lcd = methods[0]["threshold"].as_u64().unwrap();
        let conditions = methods[0]["conditionWeightedThreshold"].as_array().unwrap();
        prop_assert_eq!(conditions.len(), weights.len());
        for ((n, d), condition) in weights.iter().zip(conditions) {
            prop_assert_eq!(lcd % d, 0);
            // weight / lcd = n / d, with no division.
            prop_assert_eq!(condition["weight"].as_u64().unwrap() * d, n * lcd);
        }
        // No smaller number is a common denominator.
        for smaller in 1..lcd {
            prop_assert!(weights.iter().any(|(_, d)| smaller % d != 0));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// A derived document goes to its published form and back unchanged, and a published
    /// document changed in any one place does not come back as the derived one.
    #[test]
    fn no_changed_published_document_passes_for_the_derived_one(
        keys in 1..4usize,
        kind in any::<u8>(),
        extra in any::<bool>(),
        at in any::<prop::sample::Index>(),
        with in replacement(),
        remove in any::<bool>(),
    ) {
        let (s, derived) = derived(keys, kind, extra);
        let published = to_web(&derived).unwrap();
        prop_assert_eq!(&to_webs(&published).unwrap(), &derived);
        prop_assert_eq!(published["id"].as_str().unwrap(), s.did().web());

        let mut found = Vec::new();
        places(&published, "", &mut found);
        // The whole document is the first place; a change there is a change of everything.
        let place = &found[at.index(found.len())];
        let mut changed = published.clone();
        if remove && !place.is_empty() {
            let (parent, name) = place.rsplit_once('/').unwrap();
            match changed.pointer_mut(parent).unwrap() {
                Value::Object(map) => { map.shift_remove(name); }
                Value::Array(items) => { items.remove(name.parse().unwrap()); }
                _ => unreachable!(),
            }
        } else {
            *changed.pointer_mut(place).unwrap() = with;
        }
        prop_assume!(changed != published);
        if let Ok(back) = to_webs(&changed) {
            prop_assert_ne!(back, derived);
        }
    }
}
