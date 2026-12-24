//! A refusal test for each check of `acdc` that no other test reaches (test plan 3.1): the terms a
//! credential is made from, the sections of a credential read whole, the forms it is disclosed
//! in, and the section messages. Each test breaks one rule and expects that rule's error; a few
//! take a path no other test takes and say what it gives.

use openkeri::acdc::{
    credential, credential_as, Credential, Edge, EdgeGroup, EdgeNode, Section, Signed, Terms,
};
use openkeri::event::{Event, Format, Message};
use openkeri::keys::Signer;
use openkeri::said::{self, Kind, Sad, Version};
use serde_json::{json, Value};

const NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdh";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const DT: &str = "2027-03-15T00:00:00.000000+00:00";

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

fn map(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// Terms with one attribute, by issuer 1, under a fixed schema.
fn terms() -> Terms {
    Terms {
        issuer: signer(1).public_key(),
        schema: SCHEMA.into(),
        dt: DT.into(),
        data: map(json!({ "name": "Zoe Doe" })),
        ..Terms::default()
    }
}

/// A version 2 JSON credential from the terms.
fn v2(terms: &Terms) -> Credential {
    credential_as(terms, Format::v2(Kind::Json)).expect("the credential is written")
}

/// `text` with the size its first version string states made its length.
fn resized(text: &str) -> String {
    let at = text.find("\"v\":\"").expect("a version string") + 5;
    let long = if text.as_bytes()[at + 16] == b'_' {
        17
    } else {
        19
    };
    let mut version = Version::parse(&text[at..at + long]).unwrap();
    version.size = text.len();
    format!(
        "{}{}{}",
        &text[..at],
        version.text().unwrap(),
        &text[at + long..]
    )
}

/// A credential that holds `sad` as it is, without its digests being checked.
fn held(sad: Value) -> Credential {
    Credential {
        sad: map(sad),
        raw: vec![],
    }
}

fn edge(name: &str, weight: Option<f64>) -> EdgeNode {
    EdgeNode::Edge(Edge {
        name: name.into(),
        said: SCHEMA.into(),
        schema: None,
        operators: vec![],
        weight,
        block: None,
        properties: Sad::new(),
    })
}

fn group(operator: &str, members: Vec<EdgeNode>) -> EdgeGroup {
    EdgeGroup {
        name: String::new(),
        said: None,
        operator: operator.into(),
        weight: None,
        members,
    }
}

// Averages over a group.

#[test]
fn an_average_over_a_group_with_no_members_is_refused() {
    // One value for each member, and at least one.
    refused(
        group("AVG", vec![]).average(&[]),
        "one value for each member",
    );
}

#[test]
fn a_weighted_average_whose_weights_add_up_to_zero_is_refused() {
    let weighted = group("WAVG", vec![edge("x", Some(0.0)), edge("y", Some(0.0))]);
    refused(weighted.average(&[1.0, 2.0]), "add up to zero");
}

// The edge section.

#[test]
fn an_edge_whose_n_is_not_text_is_refused() {
    // An edge names a credential by digest in `n`.
    let mut terms = terms();
    terms.edges = Some(json!({ "d": "", "x": { "n": 5 } }));
    refused(
        credential_as(&terms, Format::v2(Kind::Json)),
        "does not name a credential by digest in 'n'",
    );
}

#[test]
fn an_edge_member_that_is_text_but_not_a_digest_is_refused() {
    // A member of a group is an edge, a group or a digest.
    let mut terms = terms();
    terms.edges = Some(json!({ "d": "", "x": "not a digest" }));
    refused(
        credential_as(&terms, Format::v2(Kind::Json)),
        "is not an edge, a group or a digest",
    );
}

#[test]
fn a_version_1_edge_block_with_no_digest_is_written_and_read_as_it_is() {
    // A block with no `d` has no digest to fill in, or to hold.
    let mut terms = terms();
    terms.edges = Some(json!({ "x": { "n": SCHEMA } }));
    let made = credential(&terms).unwrap();
    assert_eq!(made.sad["e"], json!({ "x": { "n": SCHEMA } }));
    let read = Credential::parse(made.text().unwrap()).unwrap();
    assert_eq!(read, made);
}

// The attributes.

#[test]
fn an_attribute_i_with_more_after_the_identifier_is_refused() {
    // An `i` among the attributes is one whole identifier.
    let mut terms = terms();
    terms.data = map(json!({ "holder": { "i": format!("{}AAAA", signer(2).public_key()) } }));
    refused(
        credential_as(&terms, Format::v2(Kind::Json)),
        "is not an identifier",
    );
}

#[test]
fn an_attribute_rd_that_is_a_digest_or_empty_is_kept() {
    let mut terms = terms();
    terms.data = map(json!({ "link": { "rd": SCHEMA }, "none": { "rd": "" } }));
    let made = v2(&terms);
    assert_eq!(made.sad["a"]["link"]["rd"], SCHEMA);
    assert_eq!(made.sad["a"]["none"]["rd"], "");
}

#[test]
fn a_d_among_the_given_attributes_is_replaced_by_the_sections_digest() {
    // In both versions the section's `d` is its own, whatever the caller gives.
    let mut terms = terms();
    terms.data.insert("d".into(), json!("given"));
    let second = v2(&terms);
    assert!(openkeri::acdc::is_said(
        second.sad["a"]["d"].as_str().unwrap()
    ));
    let first = credential(&terms).unwrap();
    assert!(openkeri::acdc::is_said(
        first.sad["a"]["d"].as_str().unwrap()
    ));
}

#[test]
fn an_aggregate_block_that_is_not_a_map_is_refused() {
    let mut terms = terms();
    terms.aggregate = Some(vec![json!(1)]);
    refused(
        credential_as(&terms, Format::v2(Kind::Json)),
        "each block of an aggregate section is a map",
    );
}

// A credential read whole: version 1.

#[test]
fn a_version_1_message_of_another_protocol_is_refused() {
    refused(
        Credential::parse(r#"{"v":"KERI10JSON000000_"}"#),
        "not its compact serialization at the stated size",
    );
}

#[test]
fn a_version_1_credential_at_another_size_is_refused() {
    let text = credential(&terms()).unwrap().text().unwrap().to_string();
    let at = text.find("ACDC10JSON").unwrap();
    let wrong = format!(
        "{}ACDC10JSON{:06x}_{}",
        &text[..at],
        text.len() + 1,
        &text[at + 17..]
    );
    refused(
        Credential::parse(&wrong),
        "not its compact serialization at the stated size",
    );
}

#[test]
fn a_version_1_credential_not_in_compact_json_is_refused() {
    // The size is right, but a space makes the bytes other than the compact serialization.
    let text = credential(&terms()).unwrap().text().unwrap().to_string();
    let spaced = resized(&text.replacen("\",\"", "\", \"", 1));
    refused(
        Credential::parse(&spaced),
        "not its compact serialization at the stated size",
    );
}

#[test]
fn a_version_1_credential_whose_attribute_digest_does_not_hold_is_refused() {
    // The credential's own digest is made again over the changed block; the block's is not.
    let mut sad = credential(&terms()).unwrap().sad;
    sad["a"]["name"] = json!("Zed Doe");
    let sad = said::saidify(&sad, &["d"]).unwrap();
    refused(
        Credential::parse(&said::serialize(&sad)),
        "the digest of the credential's 'a' block is not the digest of the block",
    );
}

#[test]
fn a_version_1_credential_whose_rules_digest_does_not_hold_is_refused() {
    // As above, for the rule section. The digest is the one GLEIF's published vLEI rules files
    // hold, which is the digest of none of them. The refusal says that the credential's own
    // digest holds, so it is not read as a credential changed on its way.
    let mut sad = credential(&terms()).unwrap().sad;
    let rules = json!({
        "d": "EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU",
        "usageDisclaimer": { "l": "Usage of a credential asserts nothing of its holder." },
    });
    sad.insert("r".into(), rules.clone());
    let wrong = said::saidify(&sad, &["d"]).unwrap();
    refused(
        Credential::parse(&said::serialize(&wrong)),
        "'r' block is not the digest of the block, though the credential's own digest holds",
    );
    // With the block's own digest the same credential is read.
    let block = said::saidify(rules.as_object().unwrap(), &["d"]).unwrap();
    sad.insert("r".into(), Value::Object(block));
    let right = said::saidify(&sad, &["d"]).unwrap();
    Credential::parse(&said::serialize(&right)).unwrap();
}

// A credential read whole: version 2.

#[test]
fn a_version_2_message_of_another_protocol_is_refused() {
    refused(
        Credential::parse(r#"{"v":"KERICAACAAJSONAAAA."}"#),
        "does not say ACDC in the kind it is written in",
    );
}

#[test]
fn a_version_2_credential_whose_version_names_another_kind_is_refused() {
    // The bytes are JSON, found by the version string at their head; `v` says CBOR.
    refused(
        Credential::parse(r#"{"x":"ACDCCAACAAJSONAAAA.","v":"ACDCCAACAACBORAAAA."}"#),
        "does not say ACDC in the kind it is written in",
    );
}

#[test]
fn a_credential_with_both_an_attribute_and_an_aggregate_section_is_refused() {
    refused(
        Credential::parse(
            r#"{"v":"ACDCCAACAAJSONAAAA.","d":"","i":"x","s":"x","a":{"x":1},"A":["x"]}"#,
        ),
        "an attribute section or an aggregate section, not both",
    );
}

#[test]
fn a_credential_whose_schema_is_a_number_is_refused() {
    refused(
        Credential::parse(r#"{"v":"ACDCCAACAAJSONAAAA.","d":"","i":"x","s":5}"#),
        "the credential has no schema",
    );
}

#[test]
fn a_version_2_credential_not_in_compact_json_is_refused() {
    let text = v2(&terms()).text().unwrap().to_string();
    let spaced = resized(&text.replacen("\",\"", "\", \"", 1));
    refused(
        Credential::parse(&spaced),
        "not its compact serialization at the stated size",
    );
}

#[test]
fn a_version_2_credential_whose_own_digest_is_wrong_is_refused() {
    // Each block's digest holds; the credential's `d` is another digest of the same length.
    let made = v2(&terms());
    let mut sad = made.sad.clone();
    sad["d"] = made.sad["a"]["d"].clone();
    refused(
        Credential::parse(&said::serialize(&sad)),
        "the credential's digest is not the digest of its most compact form",
    );
}

// The forms of a credential.

#[test]
fn a_version_1_credential_has_no_form_with_fixed_fields() {
    refused(
        credential(&terms()).unwrap().fixed(),
        "only a version 2 credential has a form with fixed fields",
    );
}

#[test]
fn a_form_whose_digest_is_not_the_credentials_is_refused() {
    // The credential holds a `d` that is not its digest, so no form made from it has that `d`.
    let mut sad = v2(&terms()).sad;
    sad["d"] = json!(SCHEMA);
    refused(
        held(Value::Object(sad)).disclose(&[]),
        "the form made does not have the digest of the credential",
    );
}

#[test]
fn a_schema_given_by_its_digest_is_its_digest_however_it_is_disclosed() {
    let made = v2(&terms());
    assert_eq!(made.disclose(&["s"]).unwrap(), made.disclose(&[]).unwrap());
}

#[test]
fn an_aggregate_list_not_asked_for_is_disclosed_as_its_identifier() {
    let mut terms = terms();
    terms.aggregate = Some(vec![json!({ "score": 1 })]);
    let made = v2(&terms);
    assert!(made.sad["A"].is_array());
    let shown = made.disclose(&[]).unwrap();
    assert_eq!(shown.sad["A"].as_str(), made.aggregate_id());
}

#[test]
fn an_empty_aggregate_list_is_disclosed_as_it_is() {
    // A credential whose aggregate list is empty; its digest made by its most compact form.
    let mut sad = v2(&Terms {
        aggregate: Some(vec![]),
        ..terms()
    })
    .sad;
    sad["A"] = json!([]);
    let compact = held(Value::Object(sad)).compact().unwrap();
    assert_eq!(compact.sad["A"], json!([]));
    assert_eq!(compact.aggregate(), None);
    let shown = compact.disclose(&["A"]).unwrap();
    assert_eq!(shown.sad["A"], json!([]));
}

#[test]
fn a_metadata_credential_drops_the_attributes_or_empties_them_in_fixed_fields() {
    let made = v2(&Terms {
        nonce: Some(NONCE.into()),
        ..terms()
    });
    let plain = made.metadata(true).unwrap();
    assert!(plain.is_metadata() && plain.attributes().is_none());
    let fixed = made.fixed().unwrap().metadata(true).unwrap();
    assert!(fixed.is_metadata());
    assert_eq!(fixed.sad["a"], "");
    // The same for an aggregate section.
    let aggregate = v2(&Terms {
        nonce: Some(NONCE.into()),
        aggregate: Some(vec![json!({ "score": 1 })]),
        ..terms()
    });
    assert!(!aggregate.metadata(true).unwrap().sad.contains_key("A"));
    assert_eq!(
        aggregate.fixed().unwrap().metadata(true).unwrap().sad["A"],
        ""
    );
}

// A schema handed over beside a credential.

/// A schema with its `$id` made in JSON.
fn schema_block() -> Value {
    let schema = map(json!({ "$id": "", "type": "object" }));
    Value::Object(said::saidify_in(Kind::Json, &schema, &["$id"], "E").unwrap())
}

#[test]
fn a_schema_handed_over_with_another_digest_is_refused_in_the_native_form() {
    // In the native form a schema's digest is made over its native map, which differs.
    let native = credential_as(&terms(), Format::v2(Kind::Cesr)).unwrap();
    refused(
        native.expand(&[schema_block()]),
        "the schema holds the digest",
    );
}

#[test]
fn a_credential_holding_its_schema_makes_a_metadata_credential_that_holds_it_too() {
    let schema = schema_block();
    let made = v2(&Terms {
        schema: schema["$id"].as_str().unwrap().into(),
        ..terms()
    });
    let inline = made.expand(std::slice::from_ref(&schema)).unwrap();
    assert_eq!(inline.sad["s"], schema);
    let metadata = inline.metadata(true).unwrap();
    assert_eq!(metadata.sad["s"], schema);
}

// Blocks handed over to expand a credential.

#[test]
fn an_empty_aggregate_list_handed_over_has_no_place() {
    refused(v2(&terms()).expand(&[json!([])]), "nowhere");
}

#[test]
fn an_aggregate_list_handed_over_that_does_not_start_with_its_identifier_is_refused() {
    refused(
        v2(&terms()).expand(&[json!([1])]),
        "the first entry of an aggregate section is its identifier",
    );
}

#[test]
fn an_aggregate_entry_that_is_text_but_not_a_digest_is_refused() {
    refused(
        v2(&terms()).expand(&[json!(["x", "not a digest"])]),
        "an entry of an aggregate section is a block with its digest 'd', or the digest of one",
    );
}

#[test]
fn an_aggregate_entry_that_is_a_map_with_no_digest_is_refused() {
    refused(
        v2(&terms()).expand(&[json!(["x", { "score": 1 }])]),
        "an entry of an aggregate section is a block with its digest 'd', or the digest of one",
    );
}

#[test]
fn a_block_handed_over_with_no_digest_is_refused() {
    refused(
        v2(&terms()).expand(&[json!({ "score": 1 })]),
        "a block handed over has no digest of its own",
    );
}

// Reading parts of a credential.

#[test]
fn a_json_pointer_to_a_numbered_field_points_to_nothing() {
    // A number names a field by place only in a SAD path.
    refused(v2(&terms()).at("/0"), "the credential holds nothing at /0");
}

#[test]
fn a_label_that_is_not_a_section_is_refused() {
    refused(v2(&terms()).section("x"), "'x' is not a section");
}

#[test]
fn an_aggregate_section_held_as_empty_text_or_an_empty_list_holds_nothing() {
    assert_eq!(held(json!({ "A": [] })).aggregate(), None);
    assert_eq!(held(json!({ "A": "" })).aggregate_id(), None);
    // An identifier alone has no list, so no tree.
    assert!(!held(json!({ "A": SCHEMA })).aggregate_is_tree());
}

#[test]
fn an_empty_edge_section_leaves_nothing_unread() {
    assert!(held(json!({ "e": "" })).unread_edges().is_empty());
}

#[test]
fn a_credential_with_no_rule_section_has_no_rules() {
    assert!(held(json!({})).rules().unwrap().is_empty());
}

#[test]
fn a_block_shown_against_a_credential_with_no_aggregate_section_is_refused() {
    let tree = v2(&Terms {
        aggregate: Some(vec![json!({ "score": 1 }), json!({ "score": 2 })]),
        aggregate_tree: true,
        ..terms()
    });
    let proof = tree.block_proof(0).unwrap();
    let block = tree.aggregate().unwrap()[0].clone();
    refused(
        v2(&terms()).holds_block(&block, &proof),
        "the credential has no aggregate section",
    );
    // And a block that is not a map is refused against one that has.
    refused(
        tree.holds_block(&json!(1), &proof),
        "a block of an aggregate section is a map with its digest 'd'",
    );
}

#[test]
fn a_section_message_is_not_read_as_a_credential() {
    let section = v2(&terms()).section("a").unwrap();
    let message = Message::new(
        Event {
            ked: section.sad.clone(),
            raw: section.raw.clone(),
        },
        vec![],
    );
    assert_eq!(Signed::of(message).unwrap(), None);
}

// Section messages.

#[test]
fn a_section_message_of_another_protocol_is_refused() {
    refused(
        Section::parse(r#"{"v":"KERICAACAAJSONAAAA.","t":"rul"}"#),
        "states the ACDC protocol, version 2",
    );
}

#[test]
fn a_section_message_in_version_1_is_refused() {
    refused(
        Section::parse(r#"{"v":"ACDC10JSON000000_","t":"rul"}"#),
        "states the ACDC protocol, version 2",
    );
}

#[test]
fn a_section_message_whose_version_names_another_kind_is_refused() {
    refused(
        Section::parse(r#"{"x":"ACDCCAACAAJSONAAAA.","v":"ACDCCAACAACBORAAAA."}"#),
        "states the ACDC protocol, version 2, in the kind it is written in",
    );
}

#[test]
fn a_credential_is_not_a_section_message() {
    refused(
        Section::parse(v2(&terms()).text().unwrap()),
        "'acm' is not a section message",
    );
}

#[test]
fn a_section_message_with_another_field_is_refused() {
    refused(
        Section::parse(r#"{"v":"ACDCCAACAAJSONAAAA.","t":"rul","d":"","x":1,"r":{}}"#),
        "the fields of a 'rul' message are v t d r",
    );
}

#[test]
fn a_section_message_at_another_size_is_refused() {
    let section = v2(&terms()).section("a").unwrap();
    let text = section.text().unwrap();
    let at = text.find("ACDCCAACAAJSON").unwrap() + 14;
    let size = openkeri::cesr::int_to_b64(text.len() as u64 + 1, 4).unwrap();
    let wrong = format!("{}{size}{}", &text[..at], &text[at + 4..]);
    refused(
        Section::parse(&wrong),
        "bytes are not its serialization at the stated size",
    );
}

#[test]
fn a_section_message_not_in_compact_json_is_refused() {
    let section = v2(&terms()).section("a").unwrap();
    let spaced = resized(&section.text().unwrap().replacen("\",\"", "\", \"", 1));
    refused(
        Section::parse(&spaced),
        "bytes are not its serialization at the stated size",
    );
}

// The branches of `acdc` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/acdc.rs` at that time).
//
// - `rules_of`, a clause pushed with no legal text and a non-empty path (453): a block with no
//   legal text is pushed only when nothing is nested in it, and a nested rule with neither is
//   refused on the line before, so with no legal text the path there is always the section's.
// - `disclosed`, a value at an empty path (827): it is called first with a section's label
//   (`a`, `e`, `r`) or `A.<n>`, and every call below adds to that path.
