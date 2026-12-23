//! Tests that kill the last mutants of `src/watch.rs`, `src/cipher.rs`, `src/registrar.rs`,
//! `src/notice.rs`, `src/bulk.rs`, `src/observer.rs`, `src/merkle.rs` and `src/ledger.rs` that no
//! other test caught (test plan 3.2). Each test holds the code to one behaviour that a mutant of
//! it changes. The mutants no test here can catch are listed with the reason at the end of the
//! file.

use openkeri::acdc::Terms;
use openkeri::bulk;
use openkeri::cesr::{self, Primitive};
use openkeri::cipher;
use openkeri::event::{
    incept, interact, receipt, rotate, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::ledger::{self, Entry, Ledger};
use openkeri::merkle;
use openkeri::notice::{self, Notice, Standing};
use openkeri::observer::Observer;
use openkeri::registrar::{self, Registered, Registrar};
use openkeri::registry;
use openkeri::routed::{self, Heading};
use openkeri::said::{Kind, Sad};
use openkeri::salt::{self, Tier};
use openkeri::seal::Seal;
use openkeri::store::{Memory, Stored};
use openkeri::threshold::Threshold;
use openkeri::watch::{self, Evidence, Verdict, Watcher};
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const SALT: &[u8] = b"acdcspecworkexam";
const NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXcz";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A key that cannot rotate: a witness's, a watcher's or a registrar's.
fn backer(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    let error = result.unwrap_err();
    assert!(error.0.contains(words), "{error}");
}

/// The terms of an identifier with the one key `signer(base)` and these witnesses.
fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses.iter().map(|n| backer(*n).public_key()).collect(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

/// The rotation of an identifier made with `terms(base, ..)` to the key `signer(base + 1)`.
fn rotation(pre: &str, sn: u128, prior: &str, base: u8) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(base + 1).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(base + 2).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

/// An identifier with one key and no witnesses, whose events a log takes as they are made.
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

    /// Anchors seals in an interaction event and gives that event's sequence number.
    fn anchor(&mut self, seals: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        assert_eq!(
            log.process(signed(ixn, &signer(self.base))).unwrap(),
            Outcome::Accepted
        );
        self.sn
    }
}

// ---- watchers, jurors and judges ----

/// An identifier with one witness of three needed, so its controller can show two versions of
/// its first interaction, each with a receipt: the inception, and the two versions.
fn forked() -> (Message, Message, Message) {
    let icp = incept(&terms(1, &[0, 1, 2], 1)).unwrap();
    let mut inception = signed(icp.clone(), &signer(1));
    inception.witness_signatures = vec![backer(0).sign_indexed(&icp.raw, 0)];
    let version = |data: Vec<Value>, by: u8| {
        let ixn = interact(icp.pre(), 1, icp.said(), data).unwrap();
        let mut message = signed(ixn.clone(), &signer(1));
        message.witness_signatures = vec![backer(by).sign_indexed(&ixn.raw, by as u32)];
        message
    };
    let a = version(vec![], 0);
    let b = version(vec![json!({ "d": icp.said() })], 1);
    (inception, a, b)
}

/// A watcher that has seen both versions, and the evidence its juror keeps of them.
fn witnessed_fork() -> (Watcher, Evidence) {
    let (inception, a, b) = forked();
    let pre = inception.event.pre().to_string();
    let mut watcher = Watcher::new();
    watcher.see(inception).unwrap();
    watcher.see(a).unwrap();
    assert_eq!(watcher.see(b).unwrap(), Outcome::Duplicitous);
    let evidence = watcher.juror.evidence(&pre).unwrap()[0].clone();
    (watcher, evidence)
}

/// A receipt of the other version of the evidence by these non-transferable keys.
fn receipt_by(evidence: &Evidence, keys: &[u8]) -> Message {
    let other = &evidence.other.event;
    let mut message = Message::new(receipt(&evidence.pre, 1, other.said()).unwrap(), vec![]);
    message.receipts = keys
        .iter()
        .map(|n| (backer(*n).public_key(), backer(*n).sign(&other.raw)))
        .collect();
    message
}

/// A juror keeps each verified receipt of the other version by a non-transferable key once, and
/// counts the keys that are new.
#[test]
fn a_juror_keeps_each_watchers_receipt_of_the_other_version_once() {
    let (watcher, _) = witnessed_fork();
    let mut juror = watcher.juror.clone();
    let evidence = juror
        .evidence(watcher.log.identifiers().next().unwrap())
        .unwrap()[0]
        .clone();
    let pre = evidence.pre.clone();
    assert_eq!(
        juror
            .receipt(&receipt_by(&evidence, &[10]), &watcher.log)
            .unwrap(),
        1
    );
    // The same watcher again adds nothing; two others in one receipt count two.
    assert_eq!(
        juror
            .receipt(&receipt_by(&evidence, &[10]), &watcher.log)
            .unwrap(),
        0
    );
    assert_eq!(
        juror
            .receipt(&receipt_by(&evidence, &[11, 12]), &watcher.log)
            .unwrap(),
        2
    );
    let kept: Vec<String> = juror.evidence(&pre).unwrap()[0]
        .other
        .receipts
        .iter()
        .map(|(key, _)| key.clone())
        .collect();
    assert_eq!(kept, [10, 11, 12].map(|n| backer(n).public_key()).to_vec());
    // A signature over the version held, not the other, does not verify.
    let mut forged = receipt_by(&evidence, &[13]);
    forged.receipts[0].1 = backer(13).sign(&evidence.held.event.raw);
    refused(juror.receipt(&forged, &watcher.log), "does not verify");
}

fn unproven(verdict: Verdict) -> String {
    match verdict {
        Verdict::Unproven(why) => why,
        other => panic!("{other:?}"),
    }
}

/// A judge refuses evidence whose either event is of another identifier, or at another sequence
/// number, than the place the evidence names, before it weighs anything.
#[test]
fn evidence_whose_events_are_not_at_its_place_proves_nothing() {
    let (watcher, evidence) = witnessed_fork();
    let judge = Log::new();
    // Another identifier's event, at the same number.
    let mut log = Log::new();
    let mut stranger = Party::new(40, &mut log);
    stranger.anchor(vec![], &mut log);
    let strange = log
        .kel(&stranger.pre)
        .unwrap()
        .message_at(1)
        .unwrap()
        .unwrap()
        .into_owned();
    let place = "not at the place the evidence names";

    let held_elsewhere = Evidence {
        held: strange.clone(),
        ..evidence.clone()
    };
    assert!(unproven(watch::judge(&judge, &held_elsewhere)).contains(place));
    let other_elsewhere = Evidence {
        other: strange,
        ..evidence.clone()
    };
    assert!(unproven(watch::judge(&judge, &other_elsewhere)).contains(place));
    // The identifier's own inception, at number 0, as the version held at number 1.
    let inception = watcher
        .log
        .kel(&evidence.pre)
        .unwrap()
        .message_at(0)
        .unwrap()
        .unwrap()
        .into_owned();
    let held_earlier = Evidence {
        held: inception,
        ..evidence.clone()
    };
    assert!(unproven(watch::judge(&watcher.log, &held_earlier)).contains(place));
}

/// A rotation that supersedes an interaction is recovery: given as evidence beside the
/// interaction, it proves no duplicity, though the log then holds one of the two at that place.
#[test]
fn a_superseding_rotation_is_not_evidence_of_duplicity() {
    let mut log = Log::new();
    let party = Party::new(61, &mut log);
    let held = log.clone();
    let ixn = interact(&party.pre, 1, &party.prior, vec![]).unwrap();
    let rot = rotate(&rotation(&party.pre, 1, &party.prior, 61)).unwrap();
    let evidence = Evidence {
        pre: party.pre.clone(),
        sn: 1,
        held: signed(ixn, &signer(61)),
        other: signed(rot, &signer(62)),
    };
    assert!(matches!(
        watch::judge(&held, &evidence),
        Verdict::Unproven(_)
    ));
}

/// A watcher read through its store holds its key, its logs and its juror's evidence.
#[test]
fn a_watcher_opened_through_its_store_is_the_watcher_stored() {
    let (inception, a, b) = forked();
    let pre = inception.event.pre().to_string();
    let mut watcher = Watcher::with_key(backer(20)).unwrap();
    for message in [inception, a, b] {
        watcher.see(message).unwrap();
    }
    let (_, store) = Stored::new(watcher, Memory::new()).unwrap().into_parts();
    let again = Watcher::open_through(Some(backer(20)), &store, 4).unwrap();
    assert_eq!(again.pre(), Some(backer(20).public_key()));
    assert_eq!(again.log.kel(&pre).unwrap().state().unwrap().sn, 1);
    assert_eq!(again.juror.evidence(&pre).unwrap().len(), 1);
}

// ---- ciphers ----

fn x25519_pair() -> (String, String) {
    let public = cipher::public_from_signing_key(&signer(5).public_key()).unwrap();
    let seed = cesr::encode(cesr::SEED, &[5; 32]).unwrap();
    let private = cipher::private_from_seed(&seed).unwrap().to_string();
    (public, private)
}

/// Every one of the 32 bytes the caller supplies goes into the sealed box's ephemeral key, so
/// two boxes made with bytes that differ anywhere differ.
#[test]
fn each_byte_used_once_changes_the_box() {
    let (public, private) = x25519_pair();
    let once: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut changed = once;
    changed[17] ^= 1;
    let first = cipher::encrypt('C', &public, b"a secret", &once).unwrap();
    let second = cipher::encrypt('C', &public, b"a secret", &changed).unwrap();
    assert_ne!(first, second);
    assert_eq!(&cipher::decrypt(&first, &private).unwrap()[..], b"a secret");
    assert_eq!(
        &cipher::decrypt(&second, &private).unwrap()[..],
        b"a secret"
    );
}

/// Only a sealed box cipher code opens: the same sealed bytes under the code of plain bytes, or
/// a cipher with text after it, are refused, though the key would open them.
#[test]
fn only_a_whole_sealed_box_cipher_opens() {
    let (public, private) = x25519_pair();
    let text = cipher::encrypt('E', &public, b"a secret", &[9; 32]).unwrap();
    let (primitive, _) = Primitive::parse_text(&text).unwrap();
    let as_bytes = Primitive::variable('B', &primitive.raw)
        .unwrap()
        .text()
        .unwrap();
    refused(
        cipher::decrypt(&as_bytes, &private),
        "is not a sealed box cipher code",
    );
    refused(
        cipher::decrypt(&format!("{text}AAAA"), &private),
        "is not a sealed box cipher code",
    );
    assert_eq!(&cipher::decrypt(&text, &private).unwrap()[..], b"a secret");
}

// ---- ledger registrars ----

/// The terms of an identifier whose backers are these registrars, each with a seal of `block`.
fn registered(registrars: &[u8], tally: u64, block: &str) -> Inception {
    let keys: Vec<String> = registrars.iter().map(|n| backer(*n).public_key()).collect();
    Inception {
        data: keys
            .iter()
            .map(|k| Seal::backer(k, block).unwrap().to_json())
            .collect(),
        witnesses: keys,
        witness_threshold: tally,
        config: vec!["RB".into()],
        ..terms(1, &[], 0)
    }
}

fn block() -> String {
    let metadata = registrar::describe(vec![("ledger", json!("example-ledger"))]).unwrap();
    metadata["d"].as_str().unwrap().to_string()
}

/// A registrar is named by the identifier it is made with.
#[test]
fn a_registrar_is_named_by_its_key() {
    let key = backer(0).public_key();
    assert_eq!(Registrar::new(&key).unwrap().pre(), key);
}

/// A log whose one backer is a registrar names it, with the metadata its inception sealed.
#[test]
fn the_one_registrar_of_a_log_is_designated() {
    let block = block();
    let icp = incept(&registered(&[0], 1, &block)).unwrap();
    let r0 = backer(0).public_key();
    let mut log = Log::new();
    log.anchored_on_ledger(icp.pre(), icp.said(), &r0).unwrap();
    assert_eq!(
        log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Accepted
    );
    assert_eq!(
        registrar::designation(&log, icp.pre(), &r0).unwrap(),
        Some((0, block))
    );
}

/// A log whose backers are witnesses designates no registrar, even where an event seals
/// metadata for one of its witnesses.
#[test]
fn a_witness_with_a_backer_seal_is_not_a_registrar() {
    let block = block();
    let w0 = backer(0).public_key();
    let icp = incept(&Inception {
        data: vec![Seal::backer(&w0, &block).unwrap().to_json()],
        ..terms(1, &[0], 1)
    })
    .unwrap();
    assert_eq!(registrar::seal(&icp, &w0), Some(block));
    let mut message = signed(icp.clone(), &signer(1));
    message.witness_signatures = vec![backer(0).sign_indexed(&icp.raw, 0)];
    let mut log = Log::new();
    assert_eq!(
        log.receive(message, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(registrar::designation(&log, icp.pre(), &w0).unwrap(), None);
}

/// A second version of an event the registrar holds is discarded, not anchored.
#[test]
fn a_registrar_anchors_the_first_version_and_discards_another() {
    let block = block();
    let icp = incept(&registered(&[0], 1, &block)).unwrap();
    let pre = icp.pre().to_string();
    let mut registrar = Registrar::new(&backer(0).public_key()).unwrap();
    assert!(matches!(
        registrar
            .register(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
        Registered::Anchor(_)
    ));
    let first = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let second = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    assert!(matches!(
        registrar
            .register(signed(first, &signer(1)), Source::Local)
            .unwrap(),
        Registered::Anchor(_)
    ));
    assert_eq!(
        registrar
            .register(signed(second, &signer(1)), Source::Local)
            .unwrap(),
        Registered::Discarded
    );
}

/// A delegated inception that waits only for its delegator's seal is anchored while it waits.
#[test]
fn a_registrar_anchors_a_delegated_event_that_waits_for_its_delegator() {
    let block = block();
    let mut log = Log::new();
    let delegator = Party::new(30, &mut log);
    let dip = incept(&Inception {
        delegator: Some(delegator.pre.clone()),
        ..registered(&[0], 1, &block)
    })
    .unwrap();
    let mut registrar = Registrar::new(&backer(0).public_key()).unwrap();
    assert_eq!(
        registrar
            .register(signed(dip.clone(), &signer(1)), Source::Local)
            .unwrap(),
        Registered::Anchor(Entry {
            pre: dip.pre().into(),
            sn: 0,
            said: dip.said().into(),
        })
    );
    assert_eq!(registrar.due().len(), 1);
}

/// A registrar's store holds its logs.
#[test]
fn a_registrar_stores_its_logs() {
    let icp = incept(&registered(&[0], 1, &block())).unwrap();
    let mut registrar = Registrar::new(&backer(0).public_key()).unwrap();
    registrar
        .register(signed(icp.clone(), &signer(1)), Source::Local)
        .unwrap();
    let (_, store) = Stored::new(registrar, Memory::new()).unwrap().into_parts();
    let log = Log::open(&store).unwrap();
    assert_eq!(
        log.kel(icp.pre())
            .unwrap()
            .event_at(0)
            .unwrap()
            .unwrap()
            .said(),
        icp.said()
    );
}

// ---- key state notices ----

/// A log whose latest establishment event cut one witness and added another.
fn rewitnessed() -> (Log, String) {
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut inception = signed(icp.clone(), &signer(1));
    inception.witness_signatures = vec![backer(0).sign_indexed(&icp.raw, 0)];
    let mut log = Log::new();
    assert_eq!(log.process(inception).unwrap(), Outcome::Accepted);
    let rot = rotate(&Rotation {
        witness_threshold: 1,
        cuts: vec![backer(0).public_key()],
        adds: vec![backer(1).public_key()],
        ..rotation(&pre, 1, icp.said(), 1)
    })
    .unwrap();
    let mut message = signed(rot.clone(), &signer(2));
    message.witness_signatures = vec![backer(1).sign_indexed(&rot.raw, 0)];
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    (log, pre)
}

/// A notice names the backers its latest establishment event cut and added.
#[test]
fn a_notice_names_the_backers_cut_and_added() {
    let (log, pre) = rewitnessed();
    let made = Notice::of(&log.kel(&pre).unwrap(), T0).unwrap();
    assert_eq!(made.establishment.0, 1);
    assert_eq!(made.establishment.2, [backer(0).public_key()]);
    assert_eq!(made.establishment.3, [backer(1).public_key()]);
    assert_eq!(
        made.to_sad().unwrap()["ee"]["br"],
        json!([backer(0).public_key()])
    );
}

/// A record's `vn` is two numbers: two texts, or three numbers, are refused.
#[test]
fn a_notice_version_is_two_numbers() {
    let (log, pre) = rewitnessed();
    let sad = Notice::of(&log.kel(&pre).unwrap(), T0)
        .unwrap()
        .to_sad()
        .unwrap();
    assert!(Notice::from_sad(&sad).is_ok());
    for vn in [json!(["1", "0"]), json!([1, 0, 0])] {
        let mut wrong = sad.clone();
        wrong["vn"] = vn;
        refused(Notice::from_sad(&wrong), "fields of a key state record");
    }
}

/// A notice is carried only by a reply whose route starts with `/ksn`: a reply at another route,
/// or another message at that route, carries none.
#[test]
fn a_notice_travels_only_in_a_ksn_reply() {
    let (log, pre) = rewitnessed();
    let made = Notice::of(&log.kel(&pre).unwrap(), T0).unwrap();
    let heading = |route| Heading {
        sender: &pre,
        dt: T0,
        route,
    };
    let reply = made.reply(heading(""), Format::V1).unwrap();
    assert_eq!(Notice::in_reply(&reply).unwrap(), made);
    let elsewhere =
        routed::reply(heading("/end/role"), made.to_sad().unwrap(), Format::V1).unwrap();
    refused(Notice::in_reply(&elsewhere), "route starts with '/ksn'");
    let bare = routed::bare(
        heading(&format!("/ksn/{pre}")),
        made.to_sad().unwrap(),
        Format::v2(Kind::Json),
    )
    .unwrap();
    refused(Notice::in_reply(&bare), "route starts with '/ksn'");
}

/// The first-seen number is the sender's own: a notice that differs from the log only in it is
/// at the same state.
#[test]
fn a_notice_is_compared_without_its_first_seen_number() {
    let (log, pre) = rewitnessed();
    let made = Notice::of(&log.kel(&pre).unwrap(), T0).unwrap();
    assert_eq!(notice::compare(&made, &log).unwrap(), Standing::Same);
    let elsewhere = Notice {
        first_seen: made.first_seen + 7,
        ..made
    };
    assert_eq!(notice::compare(&elsewhere, &log).unwrap(), Standing::Same);
}

// ---- bulk issuance, registries, Merkle proofs and ledgers ----

/// Each nested block with a nonce gets the nonce at its own place among its siblings.
#[test]
fn nested_blocks_each_take_the_nonce_at_their_own_place() {
    let mut data = Sad::new();
    data.insert(
        "home".into(),
        json!({ "d": "", "u": "", "city": "Penzance" }),
    );
    data.insert("note".into(), json!("no block"));
    data.insert("work".into(), json!({ "d": "", "u": "", "city": "Truro" }));
    let template = Terms {
        issuer: signer(1).public_key(),
        schema: SCHEMA.into(),
        nonce: Some(NONCE.into()),
        dt: T0.into(),
        data,
        ..Terms::default()
    };
    let copy = bulk::copy(&template, 2, SALT, Tier::Test).unwrap();
    let nonce = |path: &str| json!(salt::nonce(SALT, path, Tier::Test).unwrap());
    assert_eq!(copy.data["home"]["u"], nonce("2/0/0"));
    assert_eq!(copy.data["work"]["u"], nonce("2/0/1"));
}

/// A registry of another issuer does not anchor a bulk-issued set, even where it names the
/// set's aggregate.
#[test]
fn another_issuers_registry_does_not_anchor_a_set() {
    let mut log = Log::new();
    let issuer = Party::new(1, &mut log);
    let mut other = Party::new(11, &mut log);
    let format = Format::v2(Kind::Json);
    let template = Terms {
        issuer: issuer.pre.clone(),
        schema: SCHEMA.into(),
        nonce: Some(NONCE.into()),
        dt: T0.into(),
        data: json!({ "name": "Sunspot College" })
            .as_object()
            .unwrap()
            .clone(),
        ..Terms::default()
    };
    let set = bulk::issue(&template, 2, SALT, Tier::Test, format).unwrap();
    let mut states = registry::Registries::new();
    let rip = registry::incept(&other.pre, NONCE, T0, format).unwrap();
    other.anchor(vec![rip.anchor().unwrap()], &mut log);
    states.process(rip.clone(), &log).unwrap();
    let rd = rip.said().to_string();
    let upd = registry::update(&rd, 1, rip.said(), T0, &set.aggregate, "issued", format).unwrap();
    other.anchor(vec![upd.anchor().unwrap()], &mut log);
    states.process(upd, &log).unwrap();
    refused(
        bulk::verify(
            &set.credentials[0],
            &set.proof(0).unwrap(),
            Some(&rd),
            &log,
            &states,
        ),
        "belongs to another issuer",
    );
}

/// An observer counts the registry events of a stream it takes in.
#[test]
fn an_observer_counts_the_registry_events_it_takes_from_a_stream() {
    let mut first = Observer::new();
    let mut issuer = Party::new(1, &mut first.log);
    let format = Format::v2(Kind::Json);
    let rip = registry::incept(&issuer.pre, NONCE, T0, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut first.log);
    let rd = rip.said().to_string();
    let upd = registry::update(&rd, 1, rip.said(), T0, SCHEMA, "issued", format).unwrap();
    issuer.anchor(vec![upd.anchor().unwrap()], &mut first.log);
    first.registries.process(rip, &first.log).unwrap();
    first.registries.process(upd, &first.log).unwrap();
    let stream = first.stream(&rd).unwrap().unwrap();

    let mut second = Observer::new();
    second.log = first.log.clone();
    assert_eq!(second.take_stream(&stream).unwrap(), 2);
    assert!(second.registries.registry(&rd).unwrap().is_some());
}

/// A proof gives no root for a leaf that is not a digest, where the proof's path names no
/// algorithm either.
#[test]
fn a_proof_of_one_leaf_refuses_a_leaf_that_is_not_a_digest() {
    let leaf = cesr::digest(b"leaf");
    let proof = merkle::proof(cesr::DIGEST, &[leaf.as_bytes()], 0).unwrap();
    assert_eq!(
        proof.root_of(&leaf).unwrap(),
        merkle::root(cesr::DIGEST, &[leaf.as_bytes()]).unwrap()
    );
    refused(proof.root_of("not a digest"), "is not a digest");
}

/// A ledger is empty until an entry is written on it.
#[test]
fn a_ledger_is_empty_until_written() {
    let mut ledger = ledger::Memory::new();
    assert!(ledger.is_empty());
    ledger
        .anchor(&Entry {
            pre: signer(1).public_key(),
            sn: 0,
            said: SCHEMA.into(),
        })
        .unwrap();
    assert!(!ledger.is_empty());
}

// Mutants of the listed files that no test in this file catches, and why (cargo-mutants 27.1.0,
// 21 December 2026; line numbers at main ce01d49).
//
// None is left equivalent. Three groups are caught outside this file:
// - cipher.rs 42:9 and 47:9 `next_u32` and `next_u64` with 0 and with 1, and 60:9
//   `try_fill_bytes` with `Ok(())`: the sealed box asks its generator only to fill 32 bytes, so
//   no public call reaches these. The unit test in cipher.rs's `tests` module kills each. The
//   `Drop` of `Once` (36:9) is gone: the bytes are held in `Zeroizing`, which wipes them.
// - salt.rs 84:5 `stretch` with each of its ten `Ok(Zeroizing...)` values: the stand-in of a
//   build without `argon2`, which cargo-mutants's default build never compiles. The unit test in
//   salt.rs's `without_argon2` module kills the six that compile there (the four others are
//   unviable); CI runs it with `cargo test --no-default-features --lib`.
// - wasm.rs 8:5 `call` with `String::new()` and with `"xyzzy".into()`: behind the `wasm` feature.
//   The unit test in wasm.rs kills both; CI runs it natively with
//   `cargo test --features wasm --lib wasm::`.
