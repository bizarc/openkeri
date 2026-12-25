//! Test plan 3.2: the mutants that cargo-mutants made in the core rule modules (`event`,
//! `threshold`, `said`, `seal`, `codes`, `keys`, `delegation`, `digest`, `tsn`, `path` and
//! `bada`) and that no other test caught. Each test below holds the code to a rule one or more of
//! those mutants broke. The mutants that no test can catch, because they change nothing a caller
//! can observe, are listed with the reason at the end of the file.

use openkeri::bada::Basis;
use openkeri::cesr;
use openkeri::codes::{self, Codes};
use openkeri::delegation::{self, Policy};
use openkeri::digest;
use openkeri::event::{
    incept, incept_as, interact, receipt, rotate, Event, Format, Inception, Message, Pathed,
    Rotation,
};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Algorithm, Signer};
use openkeri::notice::Standing;
use openkeri::path;
use openkeri::registry::Blinded;
use openkeri::routed::{self, Heading};
use openkeri::said::{self, Kind, Sad, Version};
use openkeri::seal::Seal;
use openkeri::store::{Memory, Stored};
use openkeri::tel::{self, Registries};
use openkeri::threshold::Threshold;
use openkeri::tsn::{self, CredentialState, RegistryState, State};
use serde_json::{json, Value};

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
const CREDENTIAL: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn map(value: Value) -> Sad {
    value.as_object().unwrap().clone()
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    match result {
        Err(e) => assert!(e.0.contains(words), "expected '{words}', got '{}'", e.0),
        Ok(value) => panic!("expected '{words}', got {value:?}"),
    }
}

/// The terms of an identifier with one key, `signer(base)`, and these witnesses.
fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses
            .iter()
            .map(|n| witness_key(*n).public_key())
            .collect(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

fn rotation(pre: &str, sn: u128, prior: &str, base: u8, k: u8, tally: u64) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(base + k).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(base + k + 1).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: tally,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

/// An identifier with one key and no witnesses, and what its controller knows of its log.
struct Party {
    base: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(base: u8, log: &mut Log) -> Self {
        let icp = incept(&terms(base, &[], 0)).unwrap();
        let party = Self {
            base,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        assert_eq!(
            log.process(signed(icp, &signer(base))).unwrap(),
            Outcome::Accepted
        );
        party
    }

    /// Anchors these seals in an interaction event and gives its sequence number.
    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        assert_eq!(
            log.process_local(signed(ixn, &signer(self.base))).unwrap(),
            Outcome::Accepted
        );
        self.sn
    }

    /// Anchors a registry event and gives the place of the anchoring event.
    fn anchor_event(&mut self, event: &Event, log: &mut Log) -> (u128, String) {
        let sn = self.anchor(
            vec![openkeri::event::seal(
                event.pre(),
                event.sn().unwrap(),
                event.said(),
            )],
            log,
        );
        (sn, self.prior.clone())
    }
}

// ---- event ----

/// One version 1 event of each kind the field table of version 1 lists beyond the key events:
/// receipts, routed messages, and the events of keripy's registries.
fn version_1_events() -> Vec<Event> {
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre();
    let heading = Heading {
        sender: pre,
        dt: DT,
        route: "/end/role",
    };
    let vcp = tel::registry_incept_backed(pre, NONCE, &[], None).unwrap();
    let registry = vcp.pre();
    let iss = tel::issue(CREDENTIAL, registry, DT).unwrap();
    let rev = tel::revoke(CREDENTIAL, registry, iss.said(), DT).unwrap();
    let bis = tel::backed_issue(CREDENTIAL, registry, 0, vcp.said(), DT).unwrap();
    let brv = tel::backed_revoke(CREDENTIAL, registry, 0, vcp.said(), bis.said(), DT).unwrap();
    let vi = cesr::digest(b"the credential");
    vec![
        receipt(pre, 0, icp.said()).unwrap(),
        routed::query(heading, "/reply", Sad::new(), Format::V1).unwrap(),
        routed::reply(heading, Sad::new(), Format::V1).unwrap(),
        routed::exchange(heading, "", None, Sad::new(), Sad::new(), Format::V1).unwrap(),
        tel::registry_rotate(
            registry,
            vcp.said(),
            1,
            &[],
            &[],
            &[witness_key(0).public_key()],
            None,
        )
        .unwrap(),
        tel::with_digest(&iss, &vi).unwrap(),
        tel::with_digest(&rev, &vi).unwrap(),
        tel::with_digest(&bis, &vi).unwrap(),
        tel::with_digest(&brv, &vi).unwrap(),
        vcp,
        rev,
        bis,
        brv,
    ]
}

/// Every kind of version 1 event in the field table has a form in each serialization kind: the
/// field table, not the event in hand, says which fields it has.
#[test]
fn each_kind_of_version_1_event_is_recast_by_its_field_table() {
    let events = version_1_events();
    let ilks: Vec<&str> = events.iter().map(Event::ilk).collect();
    assert_eq!(
        ilks,
        [
            "rct", "qry", "rpy", "exn", "vrt", "iis", "irv", "ibs", "ibr", "vcp", "rev", "bis",
            "brv"
        ]
    );
    for event in &events {
        for kind in [Kind::Cbor, Kind::Mgpk, Kind::Json] {
            let recast = event
                .recast(kind)
                .unwrap_or_else(|e| panic!("'{}' in {kind:?}: {e}", event.ilk()));
            assert_eq!(recast.ilk(), event.ilk());
            assert_eq!(recast.format(), Format { version: 1, kind });
        }
    }
}

/// The CESR-native form belongs to version 2: version 1 has no version string for it.
#[test]
fn version_1_has_no_cesr_native_version_string() {
    refused(
        Format {
            version: 1,
            kind: Kind::Cesr,
        }
        .version_string("KERI"),
        "the CESR-native form belongs to version 2 of the protocol",
    );
    assert_eq!(
        Format::V1.version_string("KERI").unwrap(),
        "KERI10JSON000000_"
    );
}

/// A version 1 message writes its source seal under `-G`, the version 1.00 code for a source
/// seal, and reads it back.
#[test]
fn a_version_1_message_carries_a_source_seal_under_its_own_code() {
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let mut message = Message::new(icp.clone(), vec![]);
    message.seals = vec![Seal::source(1, icp.said()).unwrap()];
    let attachments = message.attachments().unwrap();
    assert!(attachments.starts_with("-GAB"), "{attachments}");
    let parsed = Message::parse_stream(&message.encode().unwrap()).unwrap();
    assert_eq!(parsed[0].seal_source, Some((1, icp.said().to_string())));
}

/// Blinded blocks are written unbound first, then bound, whatever order the message holds them
/// in, and are read back in that order.
#[test]
fn blinded_blocks_are_written_unbound_then_bound() {
    let icp = incept_as(&terms(1, &[], 0), Format::v2(Kind::Json)).unwrap();
    let nonce = "0AAxyHwW6htOZ_rANOaZb2N2";
    let unbound = Blinded::new(nonce, "", "").unwrap();
    let bound = Blinded::bound(nonce, "", "", 0, "").unwrap();
    let mut message = Message::new(icp, vec![]);
    message.blinded = vec![bound.clone(), unbound.clone()];
    let parsed = Message::parse_bytes(&message.encode_bytes().unwrap()).unwrap();
    assert_eq!(parsed[0].blinded, [unbound, bound]);
}

/// A repeated signature on a part of a message is read once.
#[test]
fn a_repeated_signature_on_a_part_is_read_once() {
    let ixn = interact(
        "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        1,
        "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        vec![json!({ "d": cesr::digest(b"data") })],
    )
    .unwrap();
    let signature = signer(1).sign_indexed(&ixn.raw, 0);
    let mut part = Pathed::new("-a");
    part.signatures = vec![signature.clone(), signature.clone()];
    let mut message = Message::new(ixn, vec![]);
    message.pathed = vec![part];
    let parsed = Message::parse_stream(&message.encode().unwrap()).unwrap();
    assert_eq!(parsed[0].pathed[0].signatures, [signature]);
}

// ---- threshold ----

/// Weights whose denominators share no factors outgrow 128 bits, and the sum goes on in as many
/// words as it needs: exactly, carries and all, with the comparison word by word.
#[test]
fn weights_beyond_128_bits_are_summed_and_compared_exactly() {
    // These three sum to nearly 3: past 128 bits at the third, with a carry between words, and a
    // numerator a word longer than its denominator.
    let over = Threshold::from_json(&json!([
        "18446744073709551569/18446744073709551570",
        "18446744073709551579/18446744073709551579",
        "18446744073709551610/18446744073709551611"
    ]))
    .unwrap();
    assert!(over.satisfied_by(&[0, 1, 2]));

    // The first three sum to a little over a half: past 128 bits at the third, with numerator and
    // denominator of the same length and no word alike. The fourth key alone meets the clause.
    let under = Threshold::from_json(&json!([
        "1/15632393290034665547",
        "1/12019768873862893666",
        "2/4",
        "1"
    ]))
    .unwrap();
    assert!(!under.satisfied_by(&[0, 1, 2]));
    assert!(under.satisfied_by(&[3]));
}

/// A weight over a group must hold a list of weights, and an empty list is refused as such.
#[test]
fn a_weight_over_an_empty_group_is_refused_as_no_list() {
    refused(
        Threshold::from_json(&json!([{ "1": [] }])),
        "a weight over a group holds a list of weights",
    );
}

// ---- said ----

/// A version 2 string has its protocol and its kind in capitals: both are checked.
#[test]
fn a_version_2_string_with_a_lowercase_protocol_is_refused() {
    assert!(Version::parse("KERICAACAAJSONAAAA.").is_ok());
    refused(
        Version::parse("keriCAACAAJSONAAAA."),
        "is not a version string",
    );
    refused(
        Version::parse("KERICAACAAjsonAAAA."),
        "is not a version string",
    );
}

/// A version 1 string writes its major and minor versions as one hex digit each: 16 has no
/// place in it, for either.
#[test]
fn a_version_1_string_holds_versions_below_16_only() {
    let version = |major, minor| Version {
        protocol: "KERI".into(),
        major,
        minor,
        genus: None,
        kind: Kind::Json,
        size: 0,
    };
    assert_eq!(version(15, 15).text().unwrap(), "KERIffJSON000000_");
    for (major, minor) in [(16, 0), (1, 16)] {
        refused(
            version(major, minor).text(),
            "a version 1 string holds a major and a minor version below 16",
        );
    }
}

/// A text exactly as long as the place for its identifier takes one.
#[test]
fn a_text_just_long_enough_takes_its_identifier() {
    let placeholder = "#".repeat(44);
    let said = said::saidify_text(&placeholder, 0).unwrap();
    assert_eq!(said, cesr::digest(placeholder.as_bytes()));
    let text = format!("ab{placeholder}");
    assert!(said::saidify_text(&text, 2).is_ok());
    refused(said::saidify_text(&text, 3), "no 44 characters");
}

/// A hex number in a field map is lowercase, with no leading zeros.
#[test]
fn a_hex_field_is_lowercase_without_leading_zeros() {
    let sad = |s: &str| map(json!({ "s": s }));
    assert_eq!(said::hex(&sad("1a"), "s").unwrap(), 26);
    assert_eq!(said::hex(&sad("0"), "s").unwrap(), 0);
    for bad in ["01", "A", "1A", "00"] {
        refused(
            said::hex(&sad(bad), "s"),
            "is not a lowercase hex number without leading zeros",
        );
    }
}

/// An event's sequence number has one form: a receipt whose `s` is hex in capitals is refused,
/// since its other serializations read it back in lowercase.
#[test]
fn an_events_sequence_number_in_capitals_is_refused() {
    let d = cesr::digest(b"event");
    let text = receipt(&d, 10, &d).unwrap().text();
    assert!(Event::parse(&text).is_ok());
    let capitals = text.replace("\"s\":\"a\"", "\"s\":\"A\"");
    assert_ne!(capitals, text);
    refused(
        Event::parse(&capitals),
        "is not a lowercase hex number without leading zeros",
    );
}

// ---- seal ----

/// A seal's sequence number is lowercase hex, with no leading zeros.
#[test]
fn a_seals_sequence_number_is_lowercase_without_leading_zeros() {
    let d = cesr::digest(b"event");
    assert_eq!(
        Seal::read(&json!({ "s": "1a", "d": d })).unwrap(),
        Seal::source(26, &d).unwrap()
    );
    for bad in ["01", "A", "1A", "00"] {
        refused(
            Seal::read(&json!({ "s": bad, "d": d })),
            "is not a lowercase hex number without leading zeros",
        );
    }
}

/// A typed digest's type is a `Y` primitive: another primitive of the same length is not one.
#[test]
fn a_seals_type_is_a_y_primitive_and_not_any_of_eight_characters() {
    let d = cesr::digest(b"tree");
    assert!(Seal::typed("YCSMTCAA", &d).is_ok());
    for other in ["RAAAAAAA", "0HAAAAAA"] {
        // A whole primitive of eight characters, of another code.
        assert!(cesr::decode(other).is_ok());
        refused(
            Seal::typed(other, &d),
            "is not a 'Y' primitive of seven characters",
        );
    }
}

/// Labels of no kind of seal are refused as such, and not as seal labels out of order.
#[test]
fn labels_of_no_seal_are_not_called_out_of_order() {
    refused(
        Seal::read(&json!({ "x": "y" })),
        "the labels x are not those of a seal",
    );
    refused(
        Seal::read(&json!({ "d": cesr::digest(b"a"), "s": "1" })),
        "the seal's fields are out of order",
    );
}

// ---- codes ----

const ADMITTED_AT: &str = "2026-12-13T00:00:00.000000+00:00";
const CONTROLLER: &str = "EControllerXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

/// Codes with `CONTROLLER` admitted and given `SECRET`, sealed to `witness_key(0)`.
fn issued_codes() -> Codes {
    let mut codes = Codes::default();
    codes.admit(CONTROLLER, ADMITTED_AT);
    codes
        .issue(
            &witness_key(0).public_key(),
            CONTROLLER,
            &[signer(1).public_key()],
            Some(SECRET),
        )
        .unwrap();
    codes
}

/// A code counts for exactly 600 seconds after its time and from exactly 60 seconds before it,
/// the ends included.
#[test]
fn a_code_counts_at_both_ends_of_its_window() {
    let codes = issued_codes();
    let header = codes::authorization(SECRET, "2026-12-13T01:00:00.000000+00:00").unwrap();
    let check = |now: &str| {
        codes
            .check(&witness_key(0), CONTROLLER, &header, now)
            .unwrap()
    };
    assert!(check("2026-12-13T01:10:00.000000+00:00"));
    assert!(!check("2026-12-13T01:10:01.000000+00:00"));
    assert!(check("2026-12-13T00:59:00.000000+00:00"));
    assert!(!check("2026-12-13T00:58:59.000000+00:00"));
}

/// A code that differs from the right one in two digits, by the same bits in each, is wrong.
#[test]
fn a_code_wrong_in_two_digits_alike_is_refused() {
    let codes = issued_codes();
    let at = "2026-12-13T01:00:00.000000+00:00";
    let header = codes::authorization(SECRET, at).unwrap();
    let (code, _) = header.split_once('#').unwrap();
    // Each of the first two digits with its lowest bit flipped: '0' and '1' swap, and so on.
    let flipped: String = code
        .bytes()
        .enumerate()
        .map(|(i, b)| if i < 2 { (b ^ 1) as char } else { b as char })
        .collect();
    assert_ne!(flipped, code);
    let now = "2026-12-13T01:00:10.000000+00:00";
    let check = |header: &str| {
        codes
            .check(&witness_key(0), CONTROLLER, header, now)
            .unwrap()
    };
    assert!(check(&header));
    assert!(!check(&format!("{flipped}#{at}")));
}

/// What a witness keeps of its codes is written to its store and read back: who is admitted and
/// when, their secrets, and the operator's replies already acted on.
#[test]
fn codes_are_written_to_a_store_and_read_back() {
    let mut stored = Stored::new(Codes::default(), Memory::new()).unwrap();
    stored
        .update(|codes| {
            assert!(codes.apply(CONTROLLER, "EReply", true, ADMITTED_AT));
            codes
                .issue(
                    &witness_key(0).public_key(),
                    CONTROLLER,
                    &[signer(1).public_key()],
                    Some(SECRET),
                )
                .unwrap();
        })
        .unwrap();
    let (_, store) = stored.into_parts();
    let mut opened = Codes::open(&store).unwrap();
    assert_eq!(
        opened.admitted().collect::<Vec<_>>(),
        [(CONTROLLER, ADMITTED_AT)]
    );
    assert!(opened.has_secret(CONTROLLER));
    let at = "2026-12-13T01:00:00.000000+00:00";
    let header = codes::authorization(SECRET, at).unwrap();
    let now = "2026-12-13T01:00:10.000000+00:00";
    assert!(opened
        .check(&witness_key(0), CONTROLLER, &header, now)
        .unwrap());
    assert!(!opened.apply(CONTROLLER, "EReply", false, ADMITTED_AT));
    assert!(opened.is_admitted(CONTROLLER));
}

// ---- keys ----

/// Each algorithm has its name, and a signature code names its algorithm.
#[test]
fn algorithms_have_their_names_and_signature_codes() {
    let names: Vec<&str> = Algorithm::ALL.iter().map(|a| a.name()).collect();
    // The first four: a build with the ML-DSA-65 experiment has a fifth (tests/ml_dsa.rs).
    assert_eq!(
        names[..4],
        ["Ed25519", "ECDSA secp256k1", "ECDSA secp256r1", "Ed448"]
    );
    assert_eq!(Algorithm::of_signature_code("0B"), Some(Algorithm::Ed25519));
    assert_eq!(
        Algorithm::of_signature_code("0C"),
        Some(Algorithm::Secp256k1)
    );
    assert_eq!(
        Algorithm::of_signature_code("0I"),
        Some(Algorithm::Secp256r1)
    );
    assert_eq!(Algorithm::of_signature_code("1AAE"), Some(Algorithm::Ed448));
    assert_eq!(Algorithm::of_signature_code("0D"), None);
}

// ---- delegation ----

/// A delegator with a delegate of no witnesses, the delegate's inception accepted.
fn delegated() -> (Log, Event) {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    log.own(&delegator.pre);
    let dip = incept(&Inception {
        delegator: Some(delegator.pre.clone()),
        ..terms(41, &[], 0)
    })
    .unwrap();
    let sent = signed(dip.clone(), &signer(41));
    let seal = delegation::approve(&log, &sent, Source::Local, Policy::default()).unwrap();
    delegator.anchor(vec![seal], &mut log);
    assert_eq!(log.process_local(sent).unwrap(), Outcome::Accepted);
    (log, dip)
}

/// A rotation that leaves a pool of no witnesses as it is changes nothing, and is approved.
#[test]
fn a_delegator_approves_a_rotation_that_keeps_an_empty_pool() {
    let (log, dip) = delegated();
    let kept = rotate(&Rotation {
        delegated: true,
        ..rotation(dip.pre(), 1, dip.said(), 41, 1, 0)
    })
    .unwrap();
    let seal = delegation::approve(
        &log,
        &signed(kept.clone(), &signer(42)),
        Source::Local,
        Policy::default(),
    )
    .unwrap();
    assert_eq!(seal, json!({ "i": dip.pre(), "s": "1", "d": kept.said() }));
}

/// Witnesses added and none cut still count as a change of the pool: one added to a pool whose
/// prior tally is 0 is not approved by default.
#[test]
fn a_delegator_counts_witnesses_added_without_any_cut() {
    let (log, dip) = delegated();
    let grown = rotate(&Rotation {
        delegated: true,
        adds: vec![witness_key(5).public_key()],
        ..rotation(dip.pre(), 1, dip.said(), 41, 1, 1)
    })
    .unwrap();
    let mut message = signed(grown.clone(), &signer(42));
    message.witness_signatures = vec![witness_key(5).sign_indexed(&grown.raw, 0)];
    refused(
        delegation::approve(&log, &message, Source::Local, Policy::default()),
        "changes 1 witnesses and the pool's prior tally is 0",
    );
    delegation::approve(
        &log,
        &message,
        Source::Local,
        Policy {
            any_witness_change: true,
        },
    )
    .unwrap();
}

// ---- digest ----

/// A code outside the table is no digest code, as against one this build leaves out.
#[test]
fn a_code_outside_the_table_is_no_digest_code() {
    refused(digest::digest("Z", b"bytes"), "'Z' is not a digest code");
}

// ---- tsn ----

/// An issuer, a registry that may have backers and has none yet, and one credential issued in
/// it, all held.
struct Held {
    log: Log,
    registries: Registries,
    registry: String,
    vcp: Event,
    bis: Event,
    issued_at: (u128, String),
}

fn held() -> Held {
    let mut log = Log::new();
    let mut issuer = Party::new(1, &mut log);
    let mut registries = Registries::new();
    let vcp = tel::registry_incept_backed(&issuer.pre, NONCE, &[], None).unwrap();
    let registry = vcp.pre().to_string();
    issuer.anchor_event(&vcp, &mut log);
    registries.process(vcp.clone(), &log).unwrap();
    let bis = tel::backed_issue(CREDENTIAL, &registry, 0, vcp.said(), DT).unwrap();
    let issued_at = issuer.anchor_event(&bis, &mut log);
    registries.process(bis.clone(), &log).unwrap();
    Held {
        log,
        registries,
        registry,
        vcp,
        bis,
        issued_at,
    }
}

/// A credential's state in a registry that may have backers names the management event its
/// latest event names.
#[test]
fn a_credential_state_carries_the_management_event_its_event_names() {
    let held = held();
    let registry = held.registries.registry(&held.registry).unwrap().unwrap();
    let state = CredentialState::of(&registry, CREDENTIAL, &held.log)
        .unwrap()
        .unwrap();
    assert_eq!(state.said, held.bis.said());
    assert_eq!(
        Value::Object(state.management),
        json!({ "i": held.registry, "s": 0, "d": held.vcp.said() })
    );
    assert_eq!(state.anchor, held.issued_at);
}

/// A notice past every event held is ahead of them, not in conflict with them.
#[test]
fn a_notice_past_every_event_held_is_ahead() {
    let held = held();
    let registry = held.registries.registry(&held.registry).unwrap().unwrap();
    let mut state = RegistryState::of(&registry, DT).unwrap();
    assert_eq!(
        tsn::compare(&State::Registry(state.clone()), &held.registries, &held.log).unwrap(),
        Standing::Same
    );
    state.sn = 1;
    state.said = cesr::digest(b"a later event");
    assert_eq!(
        tsn::compare(&State::Registry(state), &held.registries, &held.log).unwrap(),
        Standing::Ahead
    );
}

/// A credential notice that places its anchor at another sequence number conflicts, even with
/// the right digest of the anchoring event.
#[test]
fn a_credential_notice_anchored_at_another_place_conflicts() {
    let held = held();
    let registry = held.registries.registry(&held.registry).unwrap().unwrap();
    let mut state = CredentialState::of(&registry, CREDENTIAL, &held.log)
        .unwrap()
        .unwrap();
    assert_eq!(
        tsn::compare(
            &State::Credential(state.clone()),
            &held.registries,
            &held.log
        )
        .unwrap(),
        Standing::Same
    );
    state.anchor.0 -= 1;
    assert_eq!(
        tsn::compare(&State::Credential(state), &held.registries, &held.log).unwrap(),
        Standing::Conflicts
    );
}

/// A reply at the bare route `/tsn/credential`, with no signer after it, carries a credential's
/// state.
#[test]
fn a_reply_at_the_bare_credential_route_is_a_credential_state() {
    let held = held();
    let registry = held.registries.registry(&held.registry).unwrap().unwrap();
    let state = CredentialState::of(&registry, CREDENTIAL, &held.log)
        .unwrap()
        .unwrap();
    let heading = Heading {
        sender: &registry.issuer,
        dt: DT,
        route: "/tsn/credential",
    };
    let reply = routed::reply(heading, state.to_sad(), Format::V1).unwrap();
    assert_eq!(State::in_reply(&reply).unwrap(), State::Credential(state));
    let elsewhere = routed::reply(
        Heading {
            route: "/tsn/other",
            ..heading
        },
        map(json!({})),
        Format::V1,
    )
    .unwrap();
    refused(
        State::in_reply(&elsewhere),
        "whose route starts with '/tsn/registry' or '/tsn/credential'",
    );
}

/// A state record starts with `vn`, a list of two whole numbers.
#[test]
fn a_state_record_starts_with_a_version_of_two_numbers() {
    let held = held();
    let registry = held.registries.registry(&held.registry).unwrap().unwrap();
    let record = RegistryState::of(&registry, DT).unwrap().to_sad();
    assert!(RegistryState::from_sad(&record).is_ok());
    let mut without = record.clone();
    without.remove("vn");
    refused(
        RegistryState::from_sad(&without),
        "the fields of a registry state record are vn",
    );
    let mut longer = record;
    longer.insert("vn".into(), json!([1, 0, 0]));
    refused(
        RegistryState::from_sad(&longer),
        "the fields of a registry state record are vn",
    );
}

// ---- path ----

/// A label where a list is pointed into is refused as not a number.
#[test]
fn a_label_into_a_list_is_refused_as_not_a_number() {
    refused(
        path::resolve(&json!({ "a": [1] }), "-a-x"),
        "'x' in the path '-a-x' points into a list and is not a number",
    );
}

/// A place in a path is decimal digits alone, as keripy reads one: a part with a sign is a
/// label, so it names a field and is refused where a list is pointed into.
#[test]
fn a_place_in_a_path_is_decimal_digits_alone() {
    let sad = json!({ "a": { "x": 1, "+1": 2 }, "b": [3, 4] });
    assert_eq!(path::resolve(&sad, "-a-+1").unwrap(), &json!(2));
    assert_eq!(path::resolve(&sad, "-b-1").unwrap(), &json!(4));
    refused(
        path::resolve(&sad, "-b-+1"),
        "'+1' in the path '-b-+1' points into a list and is not a number",
    );
}

// ---- bada ----

/// An update sealed at the same place as the one held is not later.
#[test]
fn an_update_sealed_at_the_same_place_is_not_later() {
    let at = |sn, place| Basis::Anchored { sn, place };
    assert!(!at(3, 1).later_than(&at(3, 1)).unwrap());
    assert!(at(3, 2).later_than(&at(3, 1)).unwrap());
    assert!(at(4, 0).later_than(&at(3, 1)).unwrap());
    assert!(!at(3, 0).later_than(&at(3, 1)).unwrap());
}

// Mutants that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main dd7a51b).
//
// src/codes.rs:271:32 (| with ^ in base32_encode): `buffer << 8` has its low 8 bits zero, so OR and XOR with a byte give the same word.
// src/codes.rs:292:32 (| with ^ in base32_decode): `buffer << 5` has its low 5 bits zero and the value is below 32, so OR and XOR give the same word.
// src/digest.rs:57:14 (guard with false in raw): in the default features, which `cargo test` and cargo-mutants build, every code in CODES has its own arm above, so the guard is reached only by codes outside CODES, for which it is already false; it differs only in a build without blake2, sha2 or sha3, which no test is run in.
// src/threshold.rs:194:33 (> with >= in Big::at_least): the line is reached only when the lengths differ, and for different lengths > and >= agree.
// src/threshold.rs:198:34 (> with >= in Big::at_least): the line is reached only when the two words differ (the != above), and for different words > and >= agree.
// src/threshold.rs:206:5 (gcd with 1): the gcd only keeps the running sum small; without it the sum leaves 128 bits sooner and goes on in meets_exactly, which is exact, so every comparison comes out the same.
// src/threshold.rs:218:26 (guard with true in Threshold::from_json): u64::from_str_radix refuses empty text itself, so the guard never decides anything.
// src/tsn.rs:318:17 (guard with false in standing): the events held of a registry or a credential run from sequence number 0 with no gap (tel takes a management event only at the next place, an issuance only at 0 and a revocation only at 1), so a place none of them holds is past all of them and no held event is later.
// src/tsn.rs:320:61 (> with == in standing): in that arm no held event is at `sn` (the find above found none), so `==` is never true and this is the mutant above, which no input can tell apart for the same reason.
// src/tsn.rs:320:61 (> with >= in standing): in that arm no held event is at `sn`, so >= and > agree on every held event.
