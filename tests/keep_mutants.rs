//! Tests that kill the mutants of `src/keep.rs`, `src/native.rs`, `src/schema.rs` and
//! `src/verify.rs` that no other test caught (test plan 3.2). Each test holds the code to one
//! behaviour that a mutant of it changes. The mutants no test can catch, because they change
//! nothing a caller can observe, are listed with the reason at the end of the file.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use openkeri::acdc::{credential_as, Credential, Terms as CredentialTerms};
use openkeri::cesr::Primitive;
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::keep::{hkdf_sha256, Derived, Keeper, Sequence, Terms};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::native;
use openkeri::registry;
use openkeri::said::{Kind, Sad};
use openkeri::salt::Tier;
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::verify::{self, Held, Report};
use serde_json::{json, Value};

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

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn sad(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

// ---- keep ----

/// The allocator of this test binary: the system's, which, while `WATCHING` is set, looks in
/// each block it frees for the secrets in `PATTERNS` and sets `SEEN` where one is still there.
/// Every block is handed out zeroed, so each byte it holds has been written.
struct Watching;

const SLOTS: usize = 3;
const WIDTH: usize = 64;
static WATCHING: AtomicBool = AtomicBool::new(false);
static SEEN: AtomicBool = AtomicBool::new(false);
static PATTERNS: [[AtomicU8; WIDTH]; SLOTS] =
    [const { [const { AtomicU8::new(0) }; WIDTH] }; SLOTS];
static LENGTHS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) {
            let size = layout.size();
            for (pattern, length) in PATTERNS.iter().zip(&LENGTHS) {
                let n = length.load(Ordering::SeqCst);
                if n == 0 || n > size {
                    continue;
                }
                'start: for start in 0..=size - n {
                    for (i, expected) in pattern[..n].iter().enumerate() {
                        let byte = std::ptr::read_volatile(ptr.add(start + i));
                        if byte != expected.load(Ordering::SeqCst) {
                            continue 'start;
                        }
                    }
                    SEEN.store(true, Ordering::SeqCst);
                }
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

fn watch(slot: usize, secret: &str) {
    let bytes = secret.as_bytes();
    assert!(bytes.len() <= WIDTH);
    for (i, b) in bytes.iter().enumerate() {
        PATTERNS[slot][i].store(*b, Ordering::SeqCst);
    }
    LENGTHS[slot].store(bytes.len(), Ordering::SeqCst);
}

#[test]
fn a_dropped_keeper_leaves_none_of_its_secrets_in_the_memory_it_frees() {
    // Salts used by no other test, so no other block freed meanwhile holds them.
    let own = openkeri::cesr::encode("0A", &[0x5a; 16]).unwrap();
    let apart = openkeri::cesr::encode("0A", &[0x6b; 16]).unwrap();
    let mut keeper = Keeper::with_source(
        Some(&own),
        Tier::Test,
        Box::new(|bytes: &mut [u8]| {
            bytes.fill(9);
            Ok(())
        }),
    )
    .unwrap();
    // An identifier with a salt of its own, held in its record, and its seeds, held by the keeper
    // in the clear.
    keeper
        .incept(&Terms {
            salt: Some(&apart),
            stem: Some("w"),
            ..Terms::default()
        })
        .unwrap();
    let seed = Sequence::new(&apart, "w", Tier::Test)
        .unwrap()
        .key(0, 0, true)
        .unwrap()
        .seed
        .to_string();
    watch(0, &own);
    watch(1, &apart);
    watch(2, &seed);
    drop(seed);
    SEEN.store(false, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    drop(keeper);
    WATCHING.store(false, Ordering::SeqCst);
    assert!(
        !SEEN.load(Ordering::SeqCst),
        "a secret of the keeper was freed without being wiped"
    );
}

#[test]
fn hkdf_gives_up_to_255_blocks_and_no_more() {
    // RFC 5869, test case 1.
    let secret = [0x0b; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let okm =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(&hkdf_sha256(&secret, &salt, &info, 42).unwrap()), okm);
    // 255 blocks of 32 bytes is the most HKDF with SHA-256 gives; its first bytes are the same.
    let longest = hkdf_sha256(&secret, &salt, &info, 8160).unwrap();
    assert_eq!(longest.len(), 8160);
    assert_eq!(hex(&longest[..42]), okm);
    refused(
        hkdf_sha256(&secret, &salt, &info, 8161),
        "gives at most 8160 bytes",
    );
}

#[test]
fn derived_keys_run_on_from_the_place_given() {
    let derived = Derived::new(&[7; 32], "keri-passkey-v1").unwrap();
    let keys: Vec<String> = derived
        .keys(0, 3, 2, true)
        .unwrap()
        .iter()
        .map(|m| m.signer.public_key())
        .collect();
    let one = |kidx| derived.key(0, kidx, true).unwrap().signer.public_key();
    assert_eq!(keys, vec![one(3), one(4)]);
    assert_ne!(one(3), one(4));
    assert_eq!(derived.keys(0, 0, 0, true).unwrap().len(), 0);
}

#[test]
fn a_keeper_lists_the_identifiers_it_holds() {
    let salt = openkeri::cesr::encode("0A", &[0x11; 16]).unwrap();
    let mut keeper = Keeper::new(Some(&salt), Tier::Test).unwrap();
    assert_eq!(keeper.identifiers().count(), 0);
    let first = keeper.incept(&Terms::default()).unwrap().keys[0].clone();
    let second = keeper.incept(&Terms::default()).unwrap().keys[0].clone();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(keeper.identifiers().cloned().collect::<Vec<_>>(), expected);
}

// ---- native ----

const V_KERI: &str = "KERICAACAAJSONAAAA.";
const V_ACDC: &str = "ACDCCAACAAJSONAAAA.";
const DT: &str = "2027-03-15T00:00:00.000000+00:00";

fn digest(n: u8) -> String {
    key_digest(&signer(n).public_key())
}

/// The field map written in the native form and read back, without its version string, which
/// the reader writes with the size it read.
fn round(sad: &Sad) -> Sad {
    let written = native::write(sad).unwrap();
    let mut read = native::read(written.as_bytes()).unwrap();
    read.remove("v");
    read
}

fn without_version(sad: &Sad) -> Sad {
    let mut sad = sad.clone();
    sad.remove("v");
    sad
}

/// A field map written as an `-I` group and read back.
fn map_round(value: Value) -> Value {
    let written = native::map(&sad(value)).unwrap();
    Value::Object(native::read(written.as_bytes()).unwrap())
}

#[test]
fn the_section_messages_have_their_fields() {
    let fields = |ilk| native::acdc_message_fields(ilk).map(|f| f.to_vec());
    assert_eq!(fields("sch"), Some(vec!["v", "t", "d", "s"]));
    assert_eq!(fields("edg"), Some(vec!["v", "t", "d", "e"]));
    assert_eq!(fields("rul"), Some(vec!["v", "t", "d", "r"]));
}

#[test]
fn a_primitive_field_holds_one_whole_primitive() {
    let mut credential = sad(json!({
        "v": V_ACDC, "t": "acm", "d": digest(1), "i": digest(2), "s": digest(3),
    }));
    assert!(native::write(&credential).is_ok());
    credential.insert("d".into(), json!(format!("{}AAAA", digest(1))));
    refused(native::write(&credential), "is not one whole primitive");
}

#[test]
fn a_number_field_holds_a_number_code() {
    let rip = sad(json!({
        "v": V_ACDC, "t": "rip", "d": digest(1), "u": "", "i": digest(2), "n": "5", "dt": DT,
    }));
    let written = native::write(&rip).unwrap();
    assert_eq!(written.matches("MAAF").count(), 1);
    assert_eq!(native::read(written.as_bytes()).unwrap()["n"], json!("5"));
    // A tag of the same size in the place of the number.
    refused(
        native::read(written.replace("MAAF", "Xabc").as_bytes()),
        "expected a number, found a 'X' primitive",
    );
}

/// An inception with these thresholds.
fn inception(kt: Value) -> Sad {
    sad(json!({
        "v": V_KERI, "t": "icp", "d": digest(1), "i": digest(1), "s": "0",
        "kt": kt, "k": [signer(2).public_key(), signer(3).public_key()],
        "nt": "1", "n": [digest(4)], "bt": "0", "b": [], "c": [], "a": [],
    }))
}

#[test]
fn a_weight_is_written_reduced() {
    let icp = inception(json!(["2/4", "2/4"]));
    let written = native::write(&icp).unwrap();
    assert!(written.contains("1s2c1s2"), "{written}");
    assert_eq!(round(&icp)["kt"], json!(["1/2", "1/2"]));
}

#[test]
fn a_nested_clause_is_a_map_of_one_entry() {
    refused(
        native::write(&inception(json!([{ "1/2": ["1/2", "1/2"], "1/3": ["1"] }]))),
        "a threshold clause holds weights and single-entry maps",
    );
    let one = inception(json!([{ "1/2": ["1/2", "1/2"] }, "1/2"]));
    assert_eq!(round(&one)["kt"], json!([{ "1/2": ["1/2", "1/2"] }, "1/2"]));
}

#[test]
fn a_weighted_threshold_has_a_weight() {
    refused(
        native::write(&inception(json!([]))),
        "a weighted threshold has a weight",
    );
}

#[test]
fn a_negative_number_is_written_and_read_back() {
    assert_eq!(map_round(json!({ "n": -1 })), json!({ "n": -1 }));
}

#[test]
fn a_label_is_letters_digits_and_underscores_not_starting_with_a_digit() {
    let refusal = "is not a label a native message can hold";
    refused(native::map(&sad(json!({ "1a": 1 }))), refusal);
    refused(native::map(&sad(json!({ "a-b": 1 }))), refusal);
    assert_eq!(map_round(json!({ "_a1": 1 })), json!({ "_a1": 1 }));
}

#[test]
fn long_text_is_written_as_base64_where_it_reads_back_the_same() {
    // Twelve Base64 characters not starting with `A`: three quadlets of Base64 text.
    assert_eq!(
        native::value(&json!("bcdefghijklm")).unwrap(),
        "4AADbcdefghijklm"
    );
    // Text that starts with `A` and has no filler, or one 'A' of it, would lose its `A` on
    // reading, and text that starts with `-` would lose that: each is written with the escape
    // `-` before it, as keripy writes them (the values are keripy's `Labeler(text=...)`).
    for (text, keripy) in [
        ("Abcdefghijkl", "6AAEAAA-Abcdefghijkl"),
        ("Abcdefghijklmno", "4AAE-Abcdefghijklmno"),
        ("Abcdefghijklmn", "5AAEAAAbcdefghijklmn"),
        ("-bcdefghijklm", "5AAEAA--bcdefghijklm"),
    ] {
        assert_eq!(native::value(&json!(text)).unwrap(), keripy, "{text}");
    }
    for text in [
        "bcdefghijklm",
        "Abcdefghijkl",
        "abcdefghijklmn",
        "Abcdefghijklmno",
    ] {
        assert_eq!(
            map_round(json!({ "x": text, text: 1 })),
            json!({ "x": text, text: 1 })
        );
    }
    // A label holds no '-', so this one is a value only.
    assert_eq!(
        map_round(json!({ "x": "-bcdefghijklm" })),
        json!({ "x": "-bcdefghijklm" })
    );
}

#[test]
fn text_of_one_or_two_bytes_has_its_own_code() {
    assert_eq!(native::value(&json!("!")).unwrap(), "VAAh");
    assert_eq!(native::value(&json!("!!")).unwrap(), "WCEh");
    assert_eq!(
        map_round(json!({ "a": "!", "b": "!!" })),
        json!({ "a": "!", "b": "!!" })
    );
}

#[test]
fn text_that_reads_as_a_special_primitive_is_escaped() {
    // Null, a tag, Base64 text, and a primitive with text after it.
    for text in ["1AAK", "Xabc", "4AABabcd", "Xabcdefg"] {
        assert_eq!(
            map_round(json!({ "x": text })),
            json!({ "x": text }),
            "{text}"
        );
    }
    assert_eq!(native::value(&json!("1AAK")).unwrap(), "1AAO1AAK");
    assert_eq!(native::value(&json!("Xabc")).unwrap(), "1AAOXabc");
}

#[test]
fn a_schema_block_is_written_with_its_own_labels() {
    let block = json!({ "$id": "x", "type": "object" });
    let written = native::schema_map(&sad(block.clone())).unwrap();
    assert!(written.starts_with("-I"), "{written}");
    assert_eq!(
        Value::Object(native::read(written.as_bytes()).unwrap()),
        block
    );
}

/// An interaction that anchors these seals.
fn interaction(seals: Value) -> Sad {
    sad(json!({
        "v": V_KERI, "t": "ixn", "d": digest(1), "i": digest(2), "s": "1", "p": digest(3),
        "a": seals,
    }))
}

#[test]
fn seals_of_one_kind_share_a_group_and_of_two_kinds_do_not() {
    let same = interaction(json!([{ "d": digest(4) }, { "d": digest(5) }]));
    let written = native::write(&same).unwrap();
    // Two digests are 22 quadlets, in one group.
    assert_eq!(written.matches("-Q").count(), 1, "{written}");
    assert!(written.contains("-QAW"), "{written}");
    assert_eq!(round(&same), without_version(&same));
    let mixed = interaction(json!([{ "d": digest(4) }, { "rd": digest(5) }, { "d": digest(6) }]));
    assert_eq!(round(&mixed), without_version(&mixed));
}

#[test]
fn an_empty_prior_is_empty_only_in_a_routed_message() {
    let exn = sad(json!({
        "v": V_KERI, "t": "exn", "d": digest(1), "i": digest(2), "ri": digest(3), "x": "",
        "p": "", "dt": DT, "r": "/ipex/offer", "q": {}, "a": {},
    }));
    assert_eq!(round(&exn), without_version(&exn));
    // A key event's prior is a digest: an empty one is not written, since it would read back
    // as the empty code `1AAP` and not as the empty text it was.
    let ixn = interaction(json!([]));
    let mut empty = ixn.clone();
    empty.insert("p".into(), json!(""));
    let refused = native::write(&empty).unwrap_err().to_string();
    assert!(refused.contains("is not one whole primitive"), "{refused}");
}

#[test]
fn a_route_is_base64_text_where_it_reads_back_the_same() {
    assert_eq!(native::route("abcd").unwrap(), "4AABabcd");
    assert_eq!(native::route("Ab").unwrap(), "5AABAAAb");
    // Four characters starting with `A` would lose the `A` on reading; they are written as bytes.
    assert_eq!(&native::route("Abcd").unwrap()[..2], "6B");
    for route in ["abcd", "Ab", "Abcd"] {
        let written = native::route(route).unwrap();
        let (p, _) = Primitive::parse_text(&written).unwrap();
        assert_eq!(native::route_of(&p).unwrap(), route);
    }
}

#[test]
fn acdc_sections_read_back_as_written() {
    let credential = sad(json!({
        "v": V_ACDC, "t": "acm", "d": digest(1), "i": digest(2),
        "s": { "$id": "x", "type": "object" }, "a": "1AAK", "e": "", "A": "",
    }));
    assert_eq!(round(&credential), without_version(&credential));
    let compact = sad(json!({
        "v": V_ACDC, "t": "acm", "d": digest(1), "i": digest(2), "s": "Xabc", "r": "",
        "A": digest(3),
    }));
    assert_eq!(round(&compact), without_version(&compact));
}

// ---- schema ----

const SAID: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

#[test]
fn a_reference_inside_a_list_is_found() {
    assert_eq!(
        schema::references(&json!({ "oneOf": [{ "type": "string" }, { "$ref": SAID }] })).unwrap(),
        vec![SAID.to_string()]
    );
    refused(
        schema::references(&json!({ "allOf": [{ "$dynamicRef": "#x" }] })),
        "uses '$dynamicRef'",
    );
}

#[test]
fn the_compact_variant_comes_first_also_inside_a_list() {
    refused(
        schema::issue(&sad(json!({
            "$id": "", "version": "1.0.0",
            "allOf": [{ "oneOf": [{ "type": "object" }, { "type": "string" }] }],
        }))),
        "the compact variant is the first entry of the 'oneOf' at /allOf/0/oneOf",
    );
}

#[test]
fn a_one_of_with_no_compact_variant_needs_no_order() {
    schema::issue(&sad(json!({
        "$id": "", "version": "1.0.0",
        "oneOf": [{ "type": "object" }, { "type": "array" }],
    })))
    .unwrap();
    schema::issue(&sad(json!({
        "$id": "", "version": "1.0.0",
        "oneOf": [{ "type": "string" }, { "type": "string", "maxLength": 3 }],
    })))
    .unwrap();
}

#[test]
fn a_version_has_three_parts() {
    let two = schema::saidify(&sad(json!({ "$id": "", "version": "1.2" }))).unwrap();
    refused(schema::check(&two), "not major.minor.patch");
    // Each part is a number: not empty, and digits only.
    for version in ["1..0", "1.x.0", "1.0.0-rc1"] {
        let schema = schema::saidify(&sad(json!({ "$id": "", "version": version }))).unwrap();
        refused(schema::check(&schema), "not major.minor.patch");
    }
    let three = schema::saidify(&sad(json!({ "$id": "", "version": "2.0.0" }))).unwrap();
    schema::check(&three).unwrap();
    refused(
        schema::follows(&two, &three, false),
        "a schema has a 'version' of the form major.minor.patch",
    );
}

#[test]
fn a_schema_follows_itself() {
    let one = schema::saidify(&sad(json!({ "$id": "", "version": "1.0.0" }))).unwrap();
    schema::follows(&one, &one, false).unwrap();
    schema::follows(&one, &one, true).unwrap();
}

#[test]
fn a_one_of_of_text_variants_alone_keeps_them() {
    let all_text = json!({ "oneOf": [{ "type": "string" }, { "type": "string", "maxLength": 3 }] });
    assert_eq!(schema::without_compact(&all_text), all_text);
}

// ---- verify ----

struct Party {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(key: u8, log: &mut Log) -> Self {
        Self::incepted(key, None, log)
    }

    /// An identifier with key `key` (next key `key + 1`), delegated by `delegator` where given,
    /// which anchors it.
    fn incepted(key: u8, delegator: Option<&mut Party>, log: &mut Log) -> Self {
        let icp = incept(&Inception {
            delegator: delegator.as_ref().map(|d| d.pre.clone()),
            ..Inception::single(
                &signer(key).public_key(),
                &key_digest(&signer(key + 1).public_key()),
            )
        })
        .unwrap();
        if let Some(delegator) = delegator {
            delegator.anchor(vec![openkeri::event::seal(icp.pre(), 0, icp.said())], log);
        }
        let party = Self {
            key,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        party.accept(icp, log);
        party
    }

    fn accept(&self, event: Event, log: &mut Log) {
        let signature = signer(self.key).sign_indexed(&event.raw, 0);
        log.process(Message::new(event, vec![signature])).unwrap();
    }

    fn anchor(&mut self, seals: Vec<Value>, log: &mut Log) {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(ixn, log);
    }

    fn terms(
        &self,
        schema: &str,
        recipient: Option<&str>,
        edges: Option<Value>,
    ) -> CredentialTerms {
        CredentialTerms {
            issuer: self.pre.clone(),
            schema: schema.into(),
            recipient: recipient.map(String::from),
            dt: DT.into(),
            data: sad(json!({ "name": "Sunspot College" })),
            edges,
            ..CredentialTerms::default()
        }
    }

    /// A credential with no registry, issued by a seal of its digest in the log.
    fn issue(&mut self, terms: &CredentialTerms, log: &mut Log) -> Credential {
        let made = credential_as(terms, Format::v2(Kind::Json)).unwrap();
        self.anchor(vec![Seal::digest(made.said()).unwrap().to_json()], log);
        made
    }
}

fn report(
    credential: &Credential,
    log: &Log,
    held: &[Credential],
    schemas: Option<verify::Schemas>,
) -> Report {
    let v1 = tel::Registries::new();
    let states = registry::Registries::new();
    let credentials = |said: &str| held.iter().find(|c| c.said() == said).cloned();
    verify::credential_with(
        credential,
        &Held {
            log,
            registries: &v1,
            states: &states,
            credentials: &credentials,
            schemas,
        },
    )
}

/// A schema that holds any credential, told apart by its title.
fn any_schema(title: &str) -> Sad {
    schema::issue(&sad(json!({
        "$id": "", "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": title, "version": "1.0.0", "type": "object",
    })))
    .unwrap()
}

#[test]
fn a_schema_disclosed_in_the_credential_is_the_one_validated() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let block = any_schema("one");
    let made = a.issue(
        &a.terms(schema::said(&block).unwrap(), None, None),
        &mut log,
    );
    let full = made.expand(&[Value::Object(block)]).unwrap();
    assert!(full.sad["s"].is_object());
    // The verifier holds no schema: the one in the credential is enough.
    let none = |_: &str| None;
    let report = report(&full, &log, &[], Some(&none));
    assert_eq!(report.problems, Vec::<String>::new());
}

#[test]
fn an_edge_that_states_a_schema_holds_the_far_credential_to_that_schema() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let (one, two) = (any_schema("one"), any_schema("two"));
    let (one_said, two_said) = (
        schema::said(&one).unwrap().to_string(),
        schema::said(&two).unwrap().to_string(),
    );
    // The far credential is of schema one, which it discloses, and the edge states schema two.
    let far = a.issue(&a.terms(&one_said, None, None), &mut log);
    let far = far.expand(&[Value::Object(one)]).unwrap();
    let edges = json!({ "d": "", "one": { "n": far.said(), "s": two_said } });
    let near = a.issue(&a.terms(&two_said, None, Some(edges)), &mut log);
    let held = |said: &str| (said == two_said).then(|| Value::Object(two.clone()));
    let report = report(&near, &log, &[far], Some(&held));
    assert_eq!(report.problems, Vec::<String>::new());
}

#[test]
fn a_compact_member_that_names_no_held_credential_is_not_followed() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let good = a.issue(&a.terms(SAID, None, None), &mut log);
    let near = a.issue(
        &a.terms(SAID, None, Some(json!({ "d": "", "one": SAID }))),
        &mut log,
    );
    // Whatever the verifier is asked for, it answers with `good`, whose digest is another.
    let v1 = tel::Registries::new();
    let states = registry::Registries::new();
    let credentials = |_: &str| Some(good.clone());
    let report = verify::credential_with(
        &near,
        &Held {
            log: &log,
            registries: &v1,
            states: &states,
            credentials: &credentials,
            schemas: None,
        },
    );
    assert_eq!(report.edges.len(), 0);
    assert_eq!(report.problems.len(), 1);
    assert!(
        report.problems[0].contains("given by one digest"),
        "{:?}",
        report.problems
    );
}

#[test]
fn under_nor_a_member_that_fails_is_a_note_even_when_the_group_fails() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let good = a.issue(&a.terms(SAID, None, None), &mut log);
    // Never issued: no seal of its digest is in the log.
    let mut terms = a.terms(SAID, None, None);
    terms.data.insert("name".into(), json!("Nowhere College"));
    let bad = credential_as(&terms, Format::v2(Kind::Json)).unwrap();
    let edges =
        json!({ "d": "", "o": "NOR", "one": { "n": good.said() }, "two": { "n": bad.said() } });
    let near = a.issue(&a.terms(SAID, None, Some(edges)), &mut log);
    let report = report(&near, &log, &[good, bad], None);
    assert_eq!(
        report.problems,
        vec!["The edge section states NOR, and one of its members holds.".to_string()]
    );
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("The credential that the edge 'two' names does not verify.")));
}

#[test]
fn a_chain_of_sixteen_edges_is_followed_and_of_seventeen_is_not() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    let mut chain = vec![a.issue(&a.terms(SAID, None, None), &mut log)];
    for _ in 0..17 {
        let edges = json!({ "d": "", "prev": { "n": chain.last().unwrap().said() } });
        let next = a.issue(&a.terms(SAID, None, Some(edges)), &mut log);
        chain.push(next);
    }
    // chain[16] has sixteen edges below it; chain[17] seventeen.
    let sixteen = report(&chain[16], &log, &chain, None);
    assert_eq!(sixteen.problems, Vec::<String>::new());
    assert!(sixteen.ok);
    let seventeen = report(&chain[17], &log, &chain, None);
    assert!(!seventeen.ok);
    let mut deepest = &seventeen;
    while let Some((_, Some(below))) = deepest.edges.first() {
        deepest = below;
    }
    assert_eq!(
        deepest.problems,
        vec!["The chain of credentials is deeper than 16.".to_string()]
    );
}

#[test]
fn a_delegated_issuer_holds_under_di2i_up_to_sixteen_delegations_from_the_recipient() {
    let mut log = Log::new();
    let mut a = Party::new(1, &mut log);
    // A chain of delegations: chain[0] is the recipient, and each identifier after it is
    // delegated by the one before.
    let mut chain = vec![Party::new(3, &mut log)];
    for n in 0..17u8 {
        let delegator = chain.last_mut().unwrap();
        let delegate = Party::incepted(5 + 2 * n, Some(delegator), &mut log);
        chain.push(delegate);
    }
    let far = a.issue(&a.terms(SAID, Some(&chain[0].pre.clone()), None), &mut log);
    let mut by = |at: usize, log: &mut Log| {
        let issuer = &mut chain[at];
        let edges = json!({ "d": "", "one": { "n": far.said(), "o": "DI2I" } });
        let near = issuer.issue(&issuer.terms(SAID, None, Some(edges)), log);
        report(&near, log, std::slice::from_ref(&far), None)
    };
    assert_eq!(by(16, &mut log).problems, Vec::<String>::new());
    let problems = by(17, &mut log).problems;
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("issued to another identifier"),
        "{problems:?}"
    );
}

// Mutants of src/keep.rs, src/native.rs, src/schema.rs and src/verify.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 2805fbd).
//
// The build without a feature: cargo-mutants builds the default features, which include `entropy`
// and `x25519`, so it never compiles these bodies. The unit tests in keep.rs's `without_features`
// module kill each of them; CI runs those with `cargo test --no-default-features --lib`.
// - keep.rs 64:5 `entropy` with `Ok(())`: the stand-in of a build without `entropy`.
// - keep.rs 469:5 `seal` with `Ok("xyzzy".into())` and with `Ok(String::new())`: the stand-in of a
//   build without `x25519`.
// - keep.rs 474:5 `open` with each of its seven `Ok(Zeroizing...)` values: as above.
//
// - native.rs 673:23 `||` with `&&` in `read_version`: a `0O` primitive always holds ten soft
//   characters and no other primitive holds ten (`0N` keeps nine after its filler, a variable-size
//   code none), so the code is `0O` exactly when the tag is ten long.
// - schema.rs 219:52 `<` with `<=` in `compact_first`: it differs only when every variant is of
//   type `string`, and then the first one is too, so no `oneOf` is refused either way.
// - schema.rs 343:64 guard `!target.starts_with('#')` with `true` in `run::plain`: for a target
//   that starts with `#`, `said_in` reads the empty text before the `#` and finds no digest, so
//   the arm writes the target as it was, which is what `plain` does with text.
