//! Properties that hold for every input of their kind, checked on generated inputs with
//! proptest: round trips, the two CESR domains, digests across serializations, logs replayed in
//! any order and reopened from a store, thresholds, and the order of BADA updates.
//!
//! 256 cases each by default; CI runs 10,000 (`PROPTEST_CASES=10000`). A failure prints the
//! smallest input it found; proptest keeps it in `tests/properties.proptest-regressions` so it
//! runs first next time, and that file is committed with the fix.

use proptest::prelude::*;
use proptest::sample::select;

use openkeri::acdc::{self, Credential, Terms};
use openkeri::bada::{Basis, Record, Records, Taken};
use openkeri::cesr::{self, Counter, IndexedSignature, Primitive};
use openkeri::event::{
    incept_as, interact, interact_as, rotate, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::native;
use openkeri::said::{Kind, Sad};
use openkeri::store::{self, Memory, Stored};
use openkeri::tel::{self, Registries};
use openkeri::threshold::{Threshold, Weight};
use openkeri::verify;
use serde_json::{json, Map, Value};

fn signer(seed: u8) -> Signer {
    Signer::from_seed(&[seed; 32], true)
}

const KINDS: [Kind; 3] = [Kind::Json, Kind::Cbor, Kind::Mgpk];
const V2_KINDS: [Kind; 4] = [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr];

// ---- P1: primitives ----

/// The codes of the table whose size is fixed and whose code carries no value.
const FIXED: &[&str] = &[
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R", "S",
    "T", "U", "V", "W", "a", "0A", "0B", "0C", "0D", "0E", "0F", "0G", "0H", "0I", "1AAA", "1AAB",
    "1AAC", "1AAD", "1AAE", "1AAG", "1AAH", "1AAI", "1AAJ", "1AAK", "1AAL", "1AAM", "1AAO", "1AAP",
];

fn raw_size(code: &str) -> usize {
    let s = cesr::sizes(code).expect("a code of the table");
    let full = s.full.expect("fixed");
    (full - s.hard - s.soft) * 3 / 4 - s.lead
}

fn fixed_primitive() -> impl Strategy<Value = Primitive> {
    select(FIXED).prop_flat_map(|code| {
        proptest::collection::vec(any::<u8>(), raw_size(code))
            .prop_map(move |raw| Primitive::new(code, &raw))
    })
}

fn variable_primitive() -> impl Strategy<Value = Primitive> {
    (
        select(&['A', 'B', 'C', 'D', 'E', 'F', 'H'][..]),
        proptest::collection::vec(any::<u8>(), 0..300),
    )
        .prop_filter_map("a family of the table", |(family, raw)| {
            Primitive::variable(family, &raw).ok()
        })
}

fn primitive_round_trips(p: &Primitive) -> Result<(), TestCaseError> {
    let text = p.text().expect("writes as text");
    let binary = p.binary().expect("writes as binary");
    prop_assert_eq!(&cesr::to_binary(&text).expect("whole groups"), &binary);
    prop_assert_eq!(cesr::to_text(&binary).expect("whole groups"), text.clone());
    let (back, used) = Primitive::parse_text(&text).expect("reads back");
    prop_assert_eq!((&back, used), (p, text.len()));
    let (back, used) = Primitive::parse_binary(&binary).expect("reads back");
    prop_assert_eq!((&back, used), (p, binary.len()));
    Ok(())
}

proptest! {
    #[test]
    fn p1_a_fixed_primitive_round_trips_in_both_domains(p in fixed_primitive()) {
        primitive_round_trips(&p)?;
    }

    #[test]
    fn p1_a_variable_primitive_round_trips_in_both_domains(p in variable_primitive()) {
        primitive_round_trips(&p)?;
    }

    // ---- P2: indexed signatures and count codes ----

    #[test]
    fn p2_an_indexed_signature_round_trips(
        index in prop_oneof![0u32..64, 0u32..4096],
        ondex in proptest::option::of(prop_oneof![0u32..64, 0u32..4096]),
        raw in proptest::collection::vec(any::<u8>(), 64),
    ) {
        let s = IndexedSignature { index, ondex, raw, algorithm: openkeri::keys::Algorithm::Ed25519 };
        let Ok(text) = s.encode() else { return Ok(()) };
        let (back, used) = IndexedSignature::parse(&text).expect("reads back");
        prop_assert_eq!(used, text.len());
        prop_assert_eq!(back.index, s.index);
        prop_assert_eq!(back.raw, s.raw);
        // A signature for the same key in both lists may be written in the short form that
        // carries one index for both.
        prop_assert!(back.ondex == s.ondex || (s.ondex == Some(s.index) && back.ondex == Some(back.index)));
        let binary = cesr::to_binary(&text).expect("whole groups");
        let (indexed, used) = cesr::Indexed::parse_binary(&binary).expect("reads back");
        prop_assert_eq!(used, binary.len());
        prop_assert_eq!(indexed.text().expect("writes"), text);
    }

    #[test]
    fn p2_a_count_code_round_trips(
        letter in proptest::char::ranges(vec!['A'..='Z', 'a'..='z'].into()),
        count in prop_oneof![0u64..4096, 0u64..(1 << 30)],
    ) {
        let Ok(c) = Counter::new(letter, count) else { return Ok(()) };
        let text = c.text().expect("writes as text");
        let binary = c.binary().expect("writes as binary");
        prop_assert_eq!(&cesr::to_binary(&text).expect("whole groups"), &binary);
        prop_assert_eq!(Counter::parse_text(&text).expect("reads"), (c.clone(), text.len()));
        prop_assert_eq!(Counter::parse_binary(&binary).expect("reads"), (c.clone(), binary.len()));
        prop_assert_eq!(c.count, count);
    }

    // ---- P3: Base64 and numbers ----

    #[test]
    fn p3_base64_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let text = cesr::b64_encode(&bytes);
        prop_assert_eq!(cesr::b64_decode(&text).expect("decodes"), bytes);
    }

    #[test]
    fn p3_a_number_in_base64_round_trips(n in any::<u64>(), length in 1usize..12) {
        match cesr::int_to_b64(n, length) {
            Ok(text) => {
                prop_assert_eq!(text.len(), length);
                prop_assert_eq!(cesr::b64_to_int(&text).expect("decodes"), n);
            }
            // It may refuse only a number too large for the length.
            Err(_) => prop_assert!(length < 11 && n >= 64u64.pow(length as u32)),
        }
    }

    #[test]
    fn p3_a_number_primitive_round_trips(n in any::<u128>()) {
        prop_assert_eq!(cesr::number_of(&cesr::number(n)).expect("reads"), n);
    }
}

// ---- P4 and P5: events across serializations, messages ----

#[derive(Debug, Clone)]
struct Terms4 {
    keys: Vec<u8>,
    threshold: u64,
    witnesses: Vec<u8>,
    witness_threshold: u64,
    anchors: Vec<(u8, u8)>,
    self_addressing: bool,
}

fn inception_terms() -> impl Strategy<Value = Terms4> {
    (
        proptest::collection::vec(1u8..100, 1..5),
        proptest::collection::vec(100u8..200, 0..4),
        proptest::collection::vec((any::<u8>(), any::<u8>()), 0..3),
        any::<bool>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(|(keys, witnesses, anchors, self_addressing, t, w)| {
            let threshold = 1 + t % keys.len() as u64;
            let witness_threshold = if witnesses.is_empty() {
                0
            } else {
                1 + w % witnesses.len() as u64
            };
            Terms4 {
                self_addressing: self_addressing || keys.len() > 1,
                keys,
                threshold,
                witnesses,
                witness_threshold,
                anchors,
            }
        })
}

fn inception(t: &Terms4) -> Inception {
    let mut witnesses: Vec<String> = t
        .witnesses
        .iter()
        .map(|n| Signer::from_seed(&[*n; 32], false).public_key())
        .collect();
    witnesses.dedup();
    Inception {
        keys: t.keys.iter().map(|n| signer(*n).public_key()).collect(),
        threshold: Threshold::Simple(t.threshold),
        next: t.keys.iter().map(|n| key_digest(&signer(n.wrapping_add(100)).public_key())).collect(),
        next_threshold: Threshold::Simple(t.threshold),
        witness_threshold: t.witness_threshold.min(witnesses.len() as u64),
        witnesses,
        config: vec![],
        data: t
            .anchors
            .iter()
            .map(|(a, b)| json!({"i": signer(*a).public_key(), "s": format!("{b:x}"), "d": key_digest(&signer(*b).public_key())}))
            .collect(),
        self_addressing: t.self_addressing,
        delegator: None,
    }
}

proptest! {
    #[test]
    fn p4_an_event_reads_back_and_its_digest_holds_in_every_serialization(t in inception_terms()) {
        let terms = inception(&t);
        let formats = KINDS.iter().map(|k| Format { version: 1, kind: *k })
            .chain(V2_KINDS.iter().map(|k| Format::v2(*k)));
        let mut fields: Option<Vec<String>> = None;
        for format in formats {
            let Ok(event) = incept_as(&terms, format) else { continue };
            // Reading checks the digest and the size; what is read is what was written.
            let back = Event::from_bytes(format.kind, &event.raw).expect("an event reads back");
            prop_assert_eq!(&back, &event);
            if format.version == 1 {
                let names: Vec<String> = event.ked.keys().cloned().collect();
                if let Some(f) = &fields { prop_assert_eq!(f, &names); }
                fields = Some(names);
                for k in KINDS {
                    let recast = event.recast(k).expect("recasts");
                    let back = Event::from_bytes(k, &recast.raw).expect("reads back");
                    prop_assert_eq!(&back, &recast);
                    // Recasting into a kind and back again gives the same bytes and digest.
                    let again = recast.recast(format.kind).expect("recasts back");
                    prop_assert_eq!(again.raw, event.raw.clone());
                }
            }
        }
    }

    #[test]
    fn p5_a_message_round_trips_as_text_and_as_bytes(
        t in inception_terms(),
        signed_by in proptest::collection::vec(0usize..4, 1..4),
        kind in select(&KINDS[..]),
    ) {
        let terms = inception(&t);
        let event = incept_as(&terms, Format { version: 1, kind }).expect("incepts");
        let signatures = signed_by
            .iter()
            .filter(|i| **i < t.keys.len())
            .map(|i| signer(t.keys[*i]).sign_indexed(&event.raw, *i as u32))
            .collect();
        let message = Message::new(event, signatures);
        let bytes = message.encode_bytes().expect("encodes");
        let back = Message::parse_bytes(&bytes).expect("parses");
        // A signature attached twice is read once: the first of each, in order.
        let mut distinct: Vec<IndexedSignature> = Vec::new();
        for signature in &message.signatures {
            if !distinct.contains(signature) {
                distinct.push(signature.clone());
            }
        }
        let message = Message { signatures: distinct, ..message };
        prop_assert_eq!(back, vec![message.clone()]);
        if kind == Kind::Json {
            let text = message.encode().expect("encodes as text");
            prop_assert_eq!(Message::parse_stream(&text).expect("parses"), vec![message]);
        }
    }
}

// ---- P6 and P10: logs replayed ----

/// A key event log of one identifier: an inception, then rotations (true) and interactions
/// (false). Its key at each rotation is the next seed.
fn kel(steps: &[bool], base: u8) -> Vec<Message> {
    let key = |k: u8| signer(base.wrapping_add(k));
    let icp = openkeri::event::incept(&Inception::single(
        &key(0).public_key(),
        &key_digest(&key(1).public_key()),
    ))
    .expect("incepts");
    let pre = icp.pre().to_string();
    let mut prior = icp.said().to_string();
    let mut out = vec![Message::new(
        icp.clone(),
        vec![key(0).sign_indexed(&icp.raw, 0)],
    )];
    let mut k = 0u8;
    for (sn, rotates) in steps.iter().enumerate() {
        let sn = sn as u128 + 1;
        let event = if *rotates {
            k += 1;
            rotate(&Rotation {
                pre: pre.clone(),
                sn,
                prior: prior.clone(),
                keys: vec![key(k).public_key()],
                threshold: Threshold::Simple(1),
                next: vec![key_digest(&key(k + 1).public_key())],
                next_threshold: Threshold::Simple(1),
                witness_threshold: 0,
                cuts: vec![],
                adds: vec![],
                data: vec![],
                delegated: false,
                config: vec![],
            })
        } else {
            interact(&pre, sn, &prior, vec![json!({"n": sn.to_string()})])
        }
        .expect("an event");
        prior = event.said().to_string();
        out.push(Message::new(
            event.clone(),
            vec![key(k).sign_indexed(&event.raw, 0)],
        ));
    }
    out
}

fn states(log: &Log) -> Vec<(String, Option<openkeri::kel::KeyState>)> {
    let mut out: Vec<_> = log
        .identifiers()
        .map(|p| (p.clone(), log.kel(p).and_then(|k| k.state().cloned())))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Logs are slow to sign and verify in a debug build: there, these run 32 cases unless
/// `PROPTEST_CASES` says otherwise. CI runs them in release with 10,000.
fn log_cases() -> ProptestConfig {
    let default = ProptestConfig::default();
    let set = std::env::var_os("PROPTEST_CASES").is_some();
    ProptestConfig {
        cases: if cfg!(debug_assertions) && !set {
            default.cases.min(32)
        } else {
            default.cases
        },
        ..default
    }
}

proptest! {
    #![proptest_config(log_cases())]
    #[test]
    fn p6_a_log_replayed_as_text_as_binary_and_from_a_store_reaches_the_same_state(
        steps in proptest::collection::vec(any::<bool>(), 0..12),
        base in any::<u8>(),
    ) {
        let messages = kel(&steps, base);
        let mut log = Log::new();
        for m in &messages {
            log.process(m.clone()).expect("accepted in order");
        }
        let want = states(&log);

        let text: String = messages.iter().map(|m| m.encode().expect("text")).collect();
        let mut from_text = Log::new();
        from_text.process_stream(&text).expect("the text stream");
        prop_assert_eq!(states(&from_text), want.clone());

        let mut binary = Vec::new();
        for m in &messages {
            binary.extend(&m.event.raw);
            binary.extend(cesr::to_binary(&m.attachments().expect("attachments")).expect("whole groups"));
        }
        let mut from_binary = Log::new();
        from_binary.process_bytes(&binary).expect("the binary stream");
        prop_assert_eq!(states(&from_binary), want.clone());

        let (_, memory) = Stored::new(log, Memory::new()).expect("written").into_parts();
        let reopened = Log::open(&memory).expect("reopens");
        prop_assert_eq!(states(&reopened), want);
    }

    #[test]
    fn p10_a_log_delivered_in_any_order_with_copies_reaches_the_same_state(
        steps in proptest::collection::vec(any::<bool>(), 0..10),
        base in any::<u8>(),
        order in proptest::collection::vec(any::<prop::sample::Index>(), 0..40),
    ) {
        let messages = kel(&steps, base);
        let mut in_order = Log::new();
        for m in &messages {
            in_order.process(m.clone()).expect("accepted in order");
        }
        // Every message at least once, in a shuffled order with copies among them.
        let mut delivery: Vec<&Message> = order.iter().map(|i| i.get(&messages)).collect();
        delivery.extend(messages.iter());
        let n = delivery.len();
        for (j, i) in order.iter().enumerate() {
            delivery.swap(j % n, i.index(n));
        }
        let mut shuffled = Log::new();
        for m in delivery {
            let _ = shuffled.receive((*m).clone(), Source::Remote);
        }
        prop_assert_eq!(states(&shuffled), states(&in_order));
    }
}

// ---- P7 and P8: credentials ----

fn attributes() -> impl Strategy<Value = Sad> {
    proptest::collection::btree_map(
        // Two letters or more: the one-letter labels (`d`, `u`, `n`, `v` and others) are
        // reserved in a block.
        "[b-hj-mo-z][a-z]{1,6}",
        prop_oneof![
            any::<i64>().prop_map(Value::from),
            "[ -~]{0,20}".prop_map(Value::from),
            any::<bool>().prop_map(Value::from),
        ],
        0..5,
    )
    .prop_map(|m| m.into_iter().collect::<Map<String, Value>>())
}

const CREDENTIAL_FORMATS: &[Format] = &[
    Format::V1,
    Format {
        version: 1,
        kind: Kind::Cbor,
    },
    Format {
        version: 1,
        kind: Kind::Mgpk,
    },
    Format {
        version: 2,
        kind: Kind::Json,
    },
    Format {
        version: 2,
        kind: Kind::Cbor,
    },
    Format {
        version: 2,
        kind: Kind::Mgpk,
    },
    Format {
        version: 2,
        kind: Kind::Cesr,
    },
];

const ISSUER: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const SCHEMA: &str = "EBllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const DT: &str = "2027-03-15T00:00:00.000000+00:00";

proptest! {
    #[test]
    fn p7_a_credential_reads_back_and_keeps_its_digest_in_every_form(
        data in attributes(),
        format in select(CREDENTIAL_FORMATS),
    ) {
        let terms = Terms { issuer: ISSUER.into(), schema: SCHEMA.into(), dt: DT.into(), data, ..Terms::default() };
        let Ok(c) = acdc::credential_as(&terms, format) else { return Ok(()) };
        let back = Credential::from_bytes(&c.raw).expect("a credential reads back");
        prop_assert_eq!(&back, &c);
        if let Ok(compact) = c.compact() {
            prop_assert_eq!(compact.said(), c.said());
            let back = Credential::from_bytes(&compact.raw).expect("the compact form reads back");
            prop_assert_eq!(back.said(), c.said());
        }
        if let Ok(disclosed) = c.disclose(&["a"]) {
            prop_assert_eq!(disclosed.said(), c.said());
        }
    }
}

/// An issuer with a log and a registry that issued one credential.
struct Issued {
    log: Log,
    registries: Registries,
    credential: Credential,
    other: String,
}

fn issued(data: Sad) -> Issued {
    let mut log = Log::new();
    let messages = kel(&[], 7);
    let pre = messages[0].event.pre().to_string();
    log.process(messages[0].clone()).expect("icp");
    let other = kel(&[], 40)[0].event.pre().to_string();
    let vcp =
        tel::registry_incept(&pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").expect("vcp");
    let credential = acdc::credential(&Terms {
        issuer: pre.clone(),
        schema: SCHEMA.into(),
        registry: Some(vcp.pre().into()),
        dt: DT.into(),
        data,
        ..Terms::default()
    })
    .expect("a credential");
    let iss = tel::issue(credential.said(), vcp.pre(), DT).expect("iss");
    let mut prior = messages[0].event.said().to_string();
    let mut registries = Registries::new();
    for (sn, e) in [&vcp, &iss].into_iter().enumerate() {
        let ixn = interact_as(
            &pre,
            sn as u128 + 1,
            &prior,
            vec![openkeri::event::seal(
                e.pre(),
                e.sn().expect("sn"),
                e.said(),
            )],
            Format::V1,
        )
        .expect("ixn");
        prior = ixn.said().to_string();
        log.process(Message::new(
            ixn.clone(),
            vec![signer(7).sign_indexed(&ixn.raw, 0)],
        ))
        .expect("ixn");
        registries.process(e.clone(), &log).expect("registry event");
    }
    Issued {
        log,
        registries,
        credential,
        other,
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: ProptestConfig::default().cases.min(1000), ..ProptestConfig::default() })]

    #[test]
    fn p8_the_verifier_calls_good_only_the_credential_its_registry_issued(
        data in attributes(),
        change in 0usize..4,
        value in "[a-z]{1,8}",
    ) {
        let world = issued(data);
        let none = |_: &str| None;
        let original = verify::credential(&world.credential, &world.log, &world.registries, &none);
        prop_assert!(original.ok, "{:?}", original.problems);
        // One change, with the digest made again so that the credential reads.
        let mut sad = world.credential.sad.clone();
        match change {
            0 => { sad.insert("i".into(), world.other.clone().into()); }
            1 => { sad.insert("s".into(), ISSUER.into()); }
            2 => {
                if let Some(Value::Object(a)) = sad.get_mut("a") {
                    a.insert("extra".into(), value.into());
                }
            }
            _ => { sad.insert("ri".into(), ISSUER.into()); }
        }
        if let Some(Value::Object(a)) = sad.get("a").cloned() {
            let a = openkeri::said::saidify(&a, &["d"]).expect("saidify");
            sad.insert("a".into(), Value::Object(a));
        }
        let Ok(sad) = openkeri::said::saidify(&sad, &["d"]) else { return Ok(()) };
        let Ok(changed) = Credential::parse(&openkeri::said::serialize(&sad)) else { return Ok(()) };
        prop_assert_ne!(changed.said(), world.credential.said());
        let report = verify::credential(&changed, &world.log, &world.registries, &none);
        prop_assert!(!report.ok, "a changed credential verified: {}", String::from_utf8_lossy(&changed.raw));
    }
}

// ---- P9: the native form and the store's own encodings ----

fn sad_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        "[A-Za-z0-9_-]{0,20}".prop_map(Value::from),
        any::<u32>().prop_map(|n| Value::from(format!("{n:x}"))),
    ];
    leaf.prop_recursive(3, 16, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map("[a-z]{1,3}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn p9_what_the_native_form_writes_it_reads_back(
        fields in proptest::collection::btree_map("[a-z]{1,3}", sad_value(), 0..5),
    ) {
        let sad: Sad = fields.into_iter().collect();
        if let Ok(written) = native::write(&sad) {
            prop_assert_eq!(native::read(written.as_bytes()).expect("reads back"), sad);
        }
    }

    #[test]
    fn p9_store_keys_and_values_round_trip(
        parts in proptest::collection::vec("[^\u{0}]{0,12}", 1..5),
        n in any::<u128>(),
        fields in sad_value(),
        body in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        prop_assert_eq!(store::parts(&store::key(&refs)).expect("reads"), parts.clone());
        prop_assert_eq!(store::number_of(&store::number(n)).expect("reads"), n);
        let packed = store::pack(&fields, &body);
        let (f, b) = store::unpack(&packed).expect("unpacks");
        prop_assert_eq!(f, fields);
        prop_assert_eq!(b, &body[..]);
    }
}

// ---- P11: thresholds ----

fn weight() -> impl Strategy<Value = (u64, u64)> {
    (1u64..6).prop_flat_map(|d| (0..=d, Just(d)))
}

fn weighted() -> impl Strategy<Value = Vec<Vec<(u64, u64)>>> {
    proptest::collection::vec(proptest::collection::vec(weight(), 1..5), 1..3)
}

/// Whether the keys at `indices` meet the clauses, worked out with exact fractions.
fn recomputed(clauses: &[Vec<(u64, u64)>], indices: &[u32]) -> bool {
    let mut start = 0usize;
    clauses.iter().all(|clause| {
        // The sum of n/d over the signed keys of the clause, as one fraction.
        let (mut num, mut den) = (0u128, 1u128);
        for (i, (n, d)) in clause.iter().enumerate() {
            if indices.contains(&((start + i) as u32)) {
                num = num * *d as u128 + *n as u128 * den;
                den *= *d as u128;
            }
        }
        start += clause.len();
        num >= den
    })
}

proptest! {
    #[test]
    fn p11_a_threshold_is_monotonic_and_agrees_with_the_sum_of_its_weights(
        clauses in weighted(),
        indices in proptest::collection::vec(0u32..12, 0..12),
        added in 0u32..12,
        simple in 1u64..6,
    ) {
        // A threshold as an event would write it; one the specification refuses (a clause
        // whose weights sum to less than one) is not a threshold, and is left out.
        let written = Value::Array(
            clauses
                .iter()
                .map(|c| c.iter().map(|(n, d)| Value::String(format!("{n}/{d}"))).collect())
                .collect(),
        );
        let Ok(th) = Threshold::from_json(&written) else {
            let sums: Vec<bool> = clauses.iter().map(|c| recomputed(std::slice::from_ref(c), &(0..c.len() as u32).collect::<Vec<_>>())).collect();
            prop_assert!(sums.contains(&false), "a threshold whose clauses all sum to one or more was refused: {}", written);
            return Ok(());
        };
        prop_assert_eq!(
            &th,
            &Threshold::Weighted(clauses.iter().map(|c| c.iter().map(|(n, d)| Weight::Key(*n, *d)).collect()).collect())
        );
        let keys: usize = clauses.iter().map(Vec::len).sum();
        let indices: Vec<u32> = indices.into_iter().filter(|i| (*i as usize) < keys).collect();
        let met = th.satisfied_by(&indices);
        prop_assert_eq!(met, recomputed(&clauses, &indices), "{:?} by {:?}", th, indices);
        let mut more = indices.clone();
        more.push(added);
        prop_assert!(!met || th.satisfied_by(&more), "adding a signer unmet {:?}", th);
        // It writes and reads back.
        prop_assert_eq!(Threshold::from_json(&th.to_json()).expect("reads back"), th);

        let th = Threshold::Simple(simple);
        let met = th.satisfied_by(&indices);
        let mut distinct = indices.clone();
        distinct.sort_unstable();
        distinct.dedup();
        prop_assert_eq!(met, distinct.len() as u64 >= simple);
        prop_assert!(!met || th.satisfied_by(&more));
    }
}

// ---- P12: BADA ----

fn update(at: Option<u128>, second: u8, n: usize) -> Record {
    Record {
        value: Some(json!({ "n": n })),
        said: format!("update-{n}"),
        basis: Basis::Signed {
            at,
            dt: format!("2027-01-01T00:00:{second:02}.000000+00:00"),
        },
        proof: vec![],
    }
}

proptest! {
    #[test]
    fn p12_bada_updates_in_any_order_end_in_the_latest_and_never_go_back(
        bases in proptest::collection::btree_set((proptest::option::of(0u128..3), 0u8..60), 1..8),
        order in proptest::collection::vec(any::<prop::sample::Index>(), 0..16),
    ) {
        // Distinct bases, so that "the latest" is one update.
        let updates: Vec<Record> = bases.iter().enumerate().map(|(n, (at, s))| update(*at, *s, n)).collect();
        let latest = updates
            .iter()
            .max_by(|a, b| {
                let later = |x: &Record, y: &Record| x.basis.later_than(&y.basis).expect("dates");
                if later(a, b) { std::cmp::Ordering::Greater } else if later(b, a) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }
            })
            .expect("at least one")
            .clone();
        let mut shuffled = updates.clone();
        let n = shuffled.len();
        for (j, i) in order.iter().enumerate() {
            shuffled.swap(j % n, i.index(n));
        }
        // Copies of some updates arrive again.
        let copies: Vec<Record> = order.iter().take(4).map(|i| i.get(&updates).clone()).collect();
        shuffled.extend(copies);
        let mut records = Records::new();
        let mut held: Option<Record> = None;
        for u in shuffled {
            let taken = records.update("by", "name", u.clone()).expect("an update");
            let now = records.record("by", "name").expect("reads").expect("held").into_owned();
            if let Some(prior) = &held {
                // A record never moves to an update that is not later.
                prop_assert!(now == *prior || now.basis.later_than(&prior.basis).expect("dates"));
            }
            prop_assert_eq!(taken == Taken::Accepted, Some(&now) != held.as_ref());
            held = Some(now);
        }
        prop_assert_eq!(held.expect("held"), latest);
    }
}
