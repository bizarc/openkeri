//! Tests that kill the mutants of `src/acdc.rs`, `src/tel.rs` and `src/registry.rs` that no other
//! test caught (test plan 3.2). Each test holds the code to one behaviour that a mutant of it
//! changes. The mutants no test can catch, because they change nothing a caller can observe, are
//! listed with the reason at the end of the file.

use openkeri::acdc::{self, credential_as, Credential, Edge, EdgeGroup, EdgeNode, Terms};
use openkeri::event::{
    incept, interact, rotate_as, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::merkle;
use openkeri::observer::Observer;
use openkeri::registry::{self, Blinded, Transaction};
use openkeri::said::{self, Kind, Sad};
use openkeri::salt::Tier;
use openkeri::store::{Memory, Shared, Stored};
use openkeri::tel::{self, Outcome, Status, Wait};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const TEL_NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
const RIP_NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdh";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const CREDENTIAL: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";
const SALT: &[u8] = b"acdcspecworkexam";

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

fn map(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// An issuer with key 1 and next key 2, which anchors data one interaction event at a time.
struct Issuer {
    pre: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    /// The issuer and its signed inception.
    fn new() -> (Self, Message) {
        let icp = incept(&Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        ))
        .unwrap();
        let issuer = Self {
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        (issuer, signed(icp))
    }

    /// The issuer, its inception taken into a new log.
    fn with_log() -> (Self, Log) {
        let (issuer, icp) = Self::new();
        let mut log = Log::new();
        log.process(icp).unwrap();
        (issuer, log)
    }

    /// The next interaction event, anchoring `data`, signed.
    fn next(&mut self, data: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        signed(ixn)
    }

    /// Anchors `data` in `log`, and gives the sequence number of the anchoring event.
    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = self.next(data);
        log.process(ixn).unwrap();
        self.sn
    }

    /// Anchors a keripy registry event with a seal of its own.
    fn seal(&mut self, event: &Event, log: &mut Log) -> u128 {
        self.anchor(
            vec![seal(event.pre(), event.sn().unwrap(), event.said())],
            log,
        )
    }
}

fn signed(event: Event) -> Message {
    let signature = signer(1).sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// An event with its fields changed after it was written, its digest made again.
fn edited(event: &Event, edit: impl FnOnce(&mut Sad)) -> Event {
    let mut ked = event.ked.clone();
    edit(&mut ked);
    Event::from_sad(said::saidify(&ked, &["d"]).unwrap()).unwrap()
}

/// An observer with no state, writing to a new shared store after each change.
fn observed() -> (Stored<Observer, Shared<Memory>>, Shared<Memory>) {
    let shared = Shared::new(Memory::new());
    let stored = Stored::new(Observer::new(), shared.clone()).unwrap();
    (stored, shared)
}

/// Anchors `data` in the observer's log.
fn anchor_in(stored: &mut Stored<Observer, Shared<Memory>>, issuer: &mut Issuer, data: Vec<Value>) {
    let ixn = issuer.next(data);
    stored.update(|o| o.log.process(ixn)).unwrap().unwrap();
}

// ---- acdc ----

/// Terms with these attributes, by issuer 1, under a fixed schema.
fn terms_with(data: Value) -> Terms {
    Terms {
        issuer: signer(1).public_key(),
        schema: SCHEMA.into(),
        dt: DT.into(),
        data: map(data),
        ..Terms::default()
    }
}

fn v2(terms: &Terms) -> openkeri::error::Result<Credential> {
    credential_as(terms, Format::v2(Kind::Json))
}

/// A schema with its `$id` made in JSON.
fn schema_block() -> Value {
    let schema = map(json!({ "$id": "", "type": "object" }));
    Value::Object(said::saidify_in(Kind::Json, &schema, &["$id"], "E").unwrap())
}

/// A credential holding the schema itself in `s`.
fn holding_schema() -> (Credential, String) {
    let schema = schema_block();
    let id = schema["$id"].as_str().unwrap().to_string();
    let made = v2(&Terms {
        schema: id.clone(),
        ..terms_with(json!({ "name": "Zoe Doe" }))
    })
    .unwrap();
    (made.expand(&[schema]).unwrap(), id)
}

#[test]
fn only_an_acdc_message_of_a_registry_type_is_a_registry_body() {
    let body = |v: &str, t: Option<&str>| {
        let mut sad = map(json!({ "v": v }));
        if let Some(t) = t {
            sad.insert("t".into(), json!(t));
        }
        acdc::is_registry_body(&sad)
    };
    assert!(body("ACDC10JSON000000_", Some("rip")));
    assert!(body("ACDC10JSON000000_", Some("upd")));
    // A credential is not one, nor is a KERI message of a registry type, nor one with no version.
    assert!(!body("ACDC10JSON000000_", None));
    assert!(!body("ACDC10JSON000000_", Some("acm")));
    assert!(!body("KERI10JSON000000_", Some("rip")));
    assert!(!acdc::is_registry_body(&map(json!({ "t": "bup" }))));
}

#[test]
fn each_member_of_an_edge_group_gives_its_own_name() {
    let edge = Edge {
        name: "boss".into(),
        said: CREDENTIAL.into(),
        schema: None,
        operators: vec![],
        weight: None,
        block: None,
        properties: Sad::new(),
    };
    let group = EdgeGroup {
        name: "reports".into(),
        said: None,
        operator: "AND".into(),
        weight: None,
        members: vec![],
    };
    assert_eq!(EdgeNode::Edge(edge).name(), "boss");
    assert_eq!(EdgeNode::Group(group).name(), "reports");
    let compact = EdgeNode::Compact {
        name: "peer".into(),
        said: CREDENTIAL.into(),
    };
    assert_eq!(compact.name(), "peer");
}

#[test]
fn a_credential_holding_its_schema_gives_the_schema_digest() {
    let (inline, id) = holding_schema();
    assert!(inline.sad["s"].is_object());
    assert_eq!(id, "EG2X_aItxjRNLx59FAbalgQSglBH_rFGH7f3EG0r8pL6");
    assert_eq!(
        inline.schema(),
        "EG2X_aItxjRNLx59FAbalgQSglBH_rFGH7f3EG0r8pL6"
    );
}

#[test]
fn a_schema_held_in_full_is_disclosed_as_its_digest_unless_asked_for() {
    let (inline, _) = holding_schema();
    let hidden = inline.disclose(&[]).unwrap();
    assert_eq!(
        hidden.sad["s"],
        json!("EG2X_aItxjRNLx59FAbalgQSglBH_rFGH7f3EG0r8pL6")
    );
    let shown = inline.disclose(&["s"]).unwrap();
    assert!(shown.sad["s"].is_object());
}

#[test]
fn a_block_handed_over_for_an_aggregate_section_needs_its_digest() {
    let made = v2(&Terms {
        aggregate: Some(vec![json!({ "score": 1 }), json!({ "score": 2 })]),
        aggregate_tree: true,
        ..terms_with(json!({}))
    })
    .unwrap();
    let proof = made.block_proof(0).unwrap();
    made.holds_block(&made.aggregate().unwrap()[0], &proof)
        .unwrap();
    // A map with no digest is refused for what it lacks, before any proof is looked at.
    refused(
        made.holds_block(&json!({ "score": 1 }), &proof),
        "a block of an aggregate section is a map with its digest 'd'",
    );
    refused(
        made.holds_block(&json!("score"), &proof),
        "a block of an aggregate section is a map with its digest 'd'",
    );
}

#[test]
fn a_credential_without_a_nonce_has_public_attributes() {
    let made = v2(&terms_with(json!({ "name": "Zoe Doe" }))).unwrap();
    assert!(!made.has_private_attributes());
    let private = v2(&Terms {
        nonce: Some(RIP_NONCE.into()),
        ..terms_with(json!({ "name": "Zoe Doe" }))
    })
    .unwrap();
    assert!(private.has_private_attributes());
}

#[test]
fn a_section_message_gives_its_own_digest() {
    let made = v2(&terms_with(json!({ "name": "Zoe Doe" }))).unwrap();
    let section = made.section("a").unwrap();
    let own = section.sad["d"].as_str().unwrap();
    assert_eq!(own.len(), 44);
    assert_eq!(section.said(), own);
    assert!(acdc::is_said(section.said()));
}

#[test]
fn text_of_a_digest_size_that_is_no_digest_is_not_a_digest() {
    // A whole primitive of another kind decodes, and is no digest.
    assert!(!acdc::is_said(&signer(1).public_key()));
    // A digest code and a digest's length, with characters that are not Base64.
    assert!(!acdc::is_said(&format!("E{}", "#".repeat(43))));
    assert!(acdc::is_said(SCHEMA));
}

#[test]
fn a_rule_section_with_only_its_digest_holds_no_rule() {
    let made = v2(&Terms {
        rules: Some(json!({ "d": "" })),
        ..terms_with(json!({ "name": "Zoe Doe" }))
    })
    .unwrap();
    assert_eq!(made.rules().unwrap(), vec![]);
}

#[test]
fn a_block_in_a_list_holds_its_digest_first() {
    refused(
        v2(&terms_with(json!({ "list": [{ "x": 1, "d": "" }] }))),
        "a block of the attribute section holds its digest 'd' somewhere other than first",
    );
}

#[test]
fn a_nonce_in_a_list_is_held_to_its_form() {
    refused(
        v2(&terms_with(json!({ "list": [{ "u": "short" }] }))),
        "a block's 'u' is 'short', not a nonce of 128 bits or more",
    );
}

#[test]
fn opaque_cargo_is_not_looked_into_for_nonces() {
    let made = v2(&terms_with(json!({ "cargo": { "u": "short" } }))).unwrap();
    assert_eq!(made.sad["a"]["cargo"]["u"], "short");
}

#[test]
fn a_block_of_a_native_credential_is_held_to_the_labels_a_native_map_can_hold() {
    // Only a schema's labels are written as text; a block's must be field labels.
    let native = credential_as(
        &terms_with(json!({ "name": "Zoe Doe" })),
        Format::v2(Kind::Cesr),
    )
    .unwrap();
    refused(
        native.expand(&[json!({ "d": "", "bad-label": 1 })]),
        "'bad-label' is not a label a native message can hold",
    );
}

#[test]
fn a_digest_in_an_aggregate_list_is_the_place_of_its_block() {
    let made = v2(&Terms {
        aggregate: Some(vec![json!({ "score": 1 }), json!({ "score": 2 })]),
        ..terms_with(json!({}))
    })
    .unwrap();
    let compact = made.disclose(&["A"]).unwrap();
    let list = compact.sad["A"].as_array().unwrap();
    assert!(list[1].is_string() && list[2].is_string());
    let first = made.aggregate().unwrap()[0].clone();
    let expanded = compact.expand(std::slice::from_ref(&first)).unwrap();
    let list = expanded.sad["A"].as_array().unwrap();
    assert_eq!(list[1], first);
    assert!(list[2].is_string());
}

// ---- tel ----

/// An issuer, its log, and a registry with no backers that it incepted and anchored, taken in.
fn plain() -> (Issuer, Log, tel::Registries, Event) {
    let (mut issuer, mut log) = Issuer::with_log();
    let vcp = tel::registry_incept(&issuer.pre, TEL_NONCE).unwrap();
    issuer.seal(&vcp, &mut log);
    let mut registries = tel::Registries::new();
    registries.process(vcp.clone(), &log).unwrap();
    (issuer, log, registries, vcp)
}

#[test]
fn an_event_for_a_credential_whose_identifier_is_not_its_digest_is_written_in_json() {
    let iss = tel::issue(CREDENTIAL, SCHEMA, DT).unwrap();
    let cbor = edited(&iss, |ked| {
        ked.insert("v".into(), json!("KERI10CBOR000000_"));
    });
    assert!(cbor.ked["v"].as_str().unwrap().starts_with("KERI10CBOR"));
    let iis = tel::with_digest(&cbor, SCHEMA).unwrap();
    assert_eq!(iis.ilk(), "iis");
    assert!(iis.ked["v"].as_str().unwrap().starts_with("KERI10JSON"));
    assert_eq!(iis.raw[0], b'{');
}

#[test]
fn a_registry_gives_the_backer_threshold_in_force() {
    let (_, _, registries, vcp) = plain();
    assert_eq!(
        registries.registry(vcp.pre()).unwrap().unwrap().threshold(),
        0
    );

    let (mut issuer, mut log) = Issuer::with_log();
    let backers = [backer(0).public_key(), backer(1).public_key()];
    let vcp = tel::registry_incept_backed(&issuer.pre, TEL_NONCE, &backers, Some(2)).unwrap();
    issuer.seal(&vcp, &mut log);
    let mut message = Message::new(vcp.clone(), vec![]);
    message.witness_signatures = vec![
        backer(0).sign_indexed(&vcp.raw, 0),
        backer(1).sign_indexed(&vcp.raw, 1),
    ];
    let mut registries = tel::Registries::new();
    registries.process_message(&message, &log).unwrap();
    assert_eq!(
        registries.registry(vcp.pre()).unwrap().unwrap().threshold(),
        2
    );
}

#[test]
fn the_anchoring_event_named_must_seal_the_registry_event_itself() {
    let (mut issuer, mut log) = Issuer::with_log();
    let vcp = tel::registry_incept(&issuer.pre, TEL_NONCE).unwrap();
    // A seal with the event's digest, under another identifier.
    let other = signer(9).public_key();
    let at = issuer.anchor(
        vec![json!({ "i": other, "s": "0", "d": vcp.said() })],
        &mut log,
    );
    let mut message = Message::new(vcp.clone(), vec![]);
    message.seal_source = Some((at, issuer.prior.clone()));
    let mut registries = tel::Registries::new();
    refused(
        registries.process_message(&message, &log),
        &format!("the issuer's event {at:x} does not anchor this registry event"),
    );
    // A seal under the registry, at another sequence number.
    let at = issuer.anchor(
        vec![json!({ "i": vcp.pre(), "s": "1", "d": vcp.said() })],
        &mut log,
    );
    message.seal_source = Some((at, issuer.prior.clone()));
    refused(
        registries.process_message(&message, &log),
        "does not anchor this registry event",
    );
    // The seal itself.
    let at = issuer.seal(&vcp, &mut log);
    message.seal_source = Some((at, issuer.prior.clone()));
    registries.process_message(&message, &log).unwrap();
}

#[test]
fn a_registry_anchor_may_write_its_sequence_number_in_hex_text() {
    let (mut issuer, mut log) = Issuer::with_log();
    let backers = [backer(0).public_key()];
    let vcp = tel::registry_incept_backed(&issuer.pre, TEL_NONCE, &backers, Some(1)).unwrap();
    issuer.seal(&vcp, &mut log);
    let by_backer = |event: &Event| {
        let mut message = Message::new(event.clone(), vec![]);
        message.witness_signatures = vec![backer(0).sign_indexed(&event.raw, 0)];
        message
    };
    let mut registries = tel::Registries::new();
    registries.process_message(&by_backer(&vcp), &log).unwrap();

    let bis = tel::backed_issue(CREDENTIAL, vcp.pre(), 0, vcp.said(), DT).unwrap();
    assert!(bis.ked["ra"]["s"].is_number());
    let bis = edited(&bis, |ked| {
        ked["ra"]["s"] = json!("0");
    });
    let at = issuer.seal(&bis, &mut log);
    registries.process_message(&by_backer(&bis), &log).unwrap();
    assert_eq!(
        registries.status(vcp.pre(), CREDENTIAL).unwrap(),
        Status::Issued { anchored_at: at }
    );
}

#[test]
fn a_copy_of_a_held_event_adds_the_receipts_it_brings() {
    let (mut issuer, mut log) = Issuer::with_log();
    let backers = [backer(0).public_key(), backer(1).public_key()];
    let vcp = tel::registry_incept_backed(&issuer.pre, TEL_NONCE, &backers, Some(2)).unwrap();
    issuer.seal(&vcp, &mut log);
    let receipted = |n: u8| {
        let mut message = Message::new(vcp.clone(), vec![]);
        message.receipts = vec![(backer(n).public_key(), backer(n).sign(&vcp.raw))];
        message
    };
    let mut registries = tel::Registries::new();
    assert_eq!(
        registries.receive(receipted(0), &log).unwrap(),
        Outcome::Waits(Wait::Backers)
    );
    // The same receipt again adds nothing.
    assert_eq!(
        registries.receive(receipted(0), &log).unwrap(),
        Outcome::Waits(Wait::Backers)
    );
    assert_eq!(
        registries.receive(receipted(1), &log).unwrap(),
        Outcome::Accepted
    );
    assert!(registries.registry(vcp.pre()).unwrap().is_some());
}

#[test]
fn an_inception_that_differs_from_the_one_held_is_refused() {
    let (_, log, mut registries, vcp) = plain();
    registries.process(vcp.clone(), &log).unwrap();
    // The same fields with other bytes: an event a caller put together, not one read.
    let mut raw = vcp.raw.clone();
    raw.push(b' ');
    let other = Event {
        ked: vcp.ked.clone(),
        raw,
    };
    refused(
        registries.process(other, &log),
        "another inception of this registry is held",
    );
}

/// An observer with `count` keripy registries, each with no backers and anchored, in a store.
fn tel_registries(count: u8) -> (Issuer, Shared<Memory>, Vec<String>) {
    let (mut stored, shared) = observed();
    let (mut issuer, icp) = Issuer::new();
    stored.update(|o| o.log.process(icp)).unwrap().unwrap();
    let mut ids = Vec::new();
    for n in 0..count {
        let vcp = tel::registry_incept(&issuer.pre, &format!("{TEL_NONCE}{n}")).unwrap();
        anchor_in(
            &mut stored,
            &mut issuer,
            vec![seal(vcp.pre(), 0, vcp.said())],
        );
        stored
            .update(|o| o.tel.process(vcp.clone(), &o.log))
            .unwrap()
            .unwrap();
        ids.push(vcp.pre().to_string());
    }
    (issuer, shared, ids)
}

#[test]
fn keripy_registries_past_the_limit_leave_memory_between_calls() {
    let (mut issuer, shared, ids) = tel_registries(3);
    let mut stored = Stored::open(shared, |s| Observer::open_through(s, 1)).unwrap();
    assert_eq!(stored.tel.in_memory(), 1);
    for (n, id) in ids.iter().enumerate() {
        let credential = format!("ECredential{n:033}");
        let iss = tel::issue(&credential, id, DT).unwrap();
        anchor_in(
            &mut stored,
            &mut issuer,
            vec![seal(iss.pre(), 0, iss.said())],
        );
        stored
            .update(|o| o.tel.process(iss.clone(), &o.log))
            .unwrap()
            .unwrap();
        assert!(stored.tel.in_memory() <= 2, "{}", stored.tel.in_memory());
    }
}

#[test]
fn an_event_taken_in_after_reading_through_the_store_is_stored_after_the_others() {
    let (mut issuer, shared, ids) = tel_registries(1);
    let mut stored = Stored::open(shared.clone(), |s| Observer::open_through(s, 4)).unwrap();
    let iss = tel::issue(CREDENTIAL, &ids[0], DT).unwrap();
    anchor_in(
        &mut stored,
        &mut issuer,
        vec![seal(iss.pre(), 0, iss.said())],
    );
    stored
        .update(|o| o.tel.process(iss.clone(), &o.log))
        .unwrap()
        .unwrap();
    // Both the inception and the issuance are in the store, each under its own place.
    let again = Observer::open(&shared).unwrap();
    assert!(matches!(
        again.tel.status(&ids[0], CREDENTIAL).unwrap(),
        Status::Issued { .. }
    ));
    let through = Observer::open_through(&shared, 4).unwrap();
    assert!(matches!(
        through.tel.status(&ids[0], CREDENTIAL).unwrap(),
        Status::Issued { .. }
    ));
}

// ---- registry ----

/// An issuer, its log, and a registry of the specification it incepted, taken in.
fn specified(format: Format) -> (Issuer, Log, registry::Registries, Transaction) {
    let (mut issuer, mut log) = Issuer::with_log();
    let rip = registry::incept(&issuer.pre, RIP_NONCE, DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut log);
    let mut registries = registry::Registries::new();
    registries.process(rip.clone(), &log).unwrap();
    (issuer, log, registries, rip)
}

/// A recovery that supersedes the key event anchoring a registry leaves the registry orphaned.
/// The store still opens: the registry is rolled back with the event that anchored it, rather
/// than the whole store being refused as damaged.
#[test]
fn a_registry_orphaned_by_a_recovery_opens_and_rolls_back() {
    let format = Format::v2(Kind::Json);
    let (mut issuer, mut log) = Issuer::with_log();
    let at_inception = issuer.prior.clone();
    let rip = registry::incept(&issuer.pre, RIP_NONCE, DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut log);
    let mut registries = registry::Registries::new();
    registries.process(rip.clone(), &log).unwrap();
    assert!(registries.registry(rip.said()).unwrap().is_some());

    // A superseding recovery at sequence number 1 replaces the interaction event that
    // anchored the registry inception, so nothing in the issuer's log anchors it any more.
    let recovery = rotate_as(
        &Rotation {
            pre: issuer.pre.clone(),
            sn: 1,
            prior: at_inception,
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(3).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        },
        Format::V1,
    )
    .unwrap();
    let signature = signer(2).sign_indexed(&recovery.raw, 0);
    assert!(matches!(
        log.process(Message::new(recovery, vec![signature]))
            .unwrap(),
        openkeri::kel::Outcome::Recovered(1)
    ));

    // The store opens, and the orphaned registry is gone rather than refused.
    let (_, store) = Stored::new(registries.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = registry::Registries::open(&store, &log).unwrap();
    assert!(again.registry(rip.said()).unwrap().is_none());
    assert!(again.identifiers().next().is_none());
}

#[test]
fn a_registry_gives_the_blocks_disclosed_to_it() {
    let format = Format::v2(Kind::Json);
    let (mut issuer, mut log, mut registries, rip) = specified(format);
    let rd = rip.said();
    let u = registry::blind(SALT, 1, Tier::Test).unwrap();
    let block = Blinded::new(&u, CREDENTIAL, "issued").unwrap();
    let bup = registry::blind_update(rd, 1, rd, DT, &block.d, format).unwrap();
    issuer.anchor(vec![bup.anchor().unwrap()], &mut log);
    registries.process(bup, &log).unwrap();
    assert_eq!(
        registries
            .registry(rd)
            .unwrap()
            .unwrap()
            .disclosed(&block.d)
            .unwrap(),
        None
    );
    registries.disclose(rd, block.clone()).unwrap();
    let held = registries.registry(rd).unwrap().unwrap();
    assert_eq!(held.disclosed(&block.d).unwrap().as_deref(), Some(&block));
    assert_eq!(held.disclosed(rd).unwrap(), None);
}

#[test]
fn a_registry_gives_the_proof_an_event_was_taken_in_under() {
    let format = Format::v2(Kind::Json);
    let (mut issuer, mut log, mut registries, rip) = specified(format);
    let rd = rip.said();
    let upd = registry::update(rd, 1, rd, DT, CREDENTIAL, "issued", format).unwrap();
    let other = openkeri::cesr::digest(b"another registry's event");
    let leaves = vec![other.clone(), upd.said().to_string(), other];
    let root = merkle::root("E", &leaves).unwrap();
    issuer.anchor(vec![merkle::seal(&root).unwrap().to_json()], &mut log);
    let proof = merkle::proof("E", &leaves, 1).unwrap();
    registries.process_in_tree(upd, &proof, &log).unwrap();
    let held = registries.registry(rd).unwrap().unwrap();
    assert_eq!(held.proof(1).unwrap().as_deref(), Some(&proof));
    assert_eq!(held.proof(0).unwrap(), None);
}

#[test]
fn another_inception_under_the_digest_of_a_held_one_is_refused_at_zero() {
    let (_, log, mut registries, rip) = specified(Format::v2(Kind::Json));
    // An inception put together by a caller, with the held one's digest and another number.
    let mut sad = rip.sad.clone();
    sad.insert("n".into(), json!("1"));
    let other = Transaction {
        sad,
        raw: rip.raw.clone(),
    };
    refused(
        registries.process(other, &log),
        "the registry holds another event at sequence number 0",
    );
}

/// An observer with `count` registries of the specification, each anchored, in a store.
fn spec_registries(count: u8, format: Format) -> (Issuer, Shared<Memory>, Vec<Transaction>) {
    let (mut stored, shared) = observed();
    let (mut issuer, icp) = Issuer::new();
    stored.update(|o| o.log.process(icp)).unwrap().unwrap();
    let mut rips = Vec::new();
    for n in 0..count {
        let nonce = format!("0ABhY2Rjc3BlY3dvcmtyYXc{n}");
        let rip = registry::incept(&issuer.pre, &nonce, DT, format).unwrap();
        anchor_in(&mut stored, &mut issuer, vec![rip.anchor().unwrap()]);
        stored
            .update(|o| o.registries.process(rip.clone(), &o.log))
            .unwrap()
            .unwrap();
        rips.push(rip);
    }
    (issuer, shared, rips)
}

#[test]
fn registries_past_the_limit_leave_memory_between_calls() {
    let format = Format::v2(Kind::Json);
    let (mut issuer, shared, rips) = spec_registries(3, format);
    let mut stored = Stored::open(shared, |s| Observer::open_through(s, 1)).unwrap();
    assert_eq!(stored.registries.in_memory(), 1);
    for rip in &rips {
        let rd = rip.said();
        let upd = registry::update(rd, 1, rd, DT, CREDENTIAL, "issued", format).unwrap();
        anchor_in(&mut stored, &mut issuer, vec![upd.anchor().unwrap()]);
        stored
            .update(|o| o.registries.process(upd.clone(), &o.log))
            .unwrap()
            .unwrap();
        assert!(
            stored.registries.in_memory() <= 2,
            "{}",
            stored.registries.in_memory()
        );
    }
}

#[test]
fn a_registry_written_in_the_native_form_is_read_back_from_the_store() {
    let format = Format::v2(Kind::Cesr);
    let (mut issuer, shared, rips) = spec_registries(1, format);
    let rd = rips[0].said().to_string();
    assert_eq!(rips[0].raw[0], b'-');
    let mut stored = Stored::open(shared.clone(), |s| Observer::open(s)).unwrap();
    let upd = registry::update(&rd, 1, &rd, DT, CREDENTIAL, "issued", format).unwrap();
    anchor_in(&mut stored, &mut issuer, vec![upd.anchor().unwrap()]);
    stored
        .update(|o| o.registries.process(upd.clone(), &o.log))
        .unwrap()
        .unwrap();
    let again = Observer::open(&shared).unwrap();
    match again.registries.state(&rd, CREDENTIAL).unwrap() {
        registry::State::Stated(standing) => assert_eq!(standing.state, "issued"),
        other => panic!("expected the credential stated, got {other:?}"),
    }
}

// Mutants of src/acdc.rs, src/tel.rs and src/registry.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main be2d202).
//
// - src/acdc.rs:292:63 `+` with `*` in `reserved_order`: `at` then holds the place of the last reserved label read instead of one past it, so a later reserved label passes `found >= at` in the same cases unless it is at that same place; that needs one label twice in a map, and no reserved list (`d u n s o w`, `d u o w`, `d u l`) names a label twice.
// - src/tel.rs:303:13 delete match arm "d" in `with_digest`: `finish` saidifies the event over `d`, which puts the placeholder in `d` before the digest is made, so the old digest left there is never read.
