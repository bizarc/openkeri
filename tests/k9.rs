//! Roadmap row K9: backers. Registries with backers and registry rotation
//! (`vcp` with backers, `vrt`, `bis`, `brv`, and the four events that carry
//! a credential's digest in `vi`), from keripy's version 1 and the PTEL
//! draft. Ledger registrar backers of a key event log: a registrar's
//! anchoring as its support, its metadata, and the registrar's part.

use openkeri::event::{
    incept, interact, rotate_as, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::registrar::{self, Entry, Registered, Registrar};
use openkeri::routed::Heading;
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::tel::{self, Registries, Status, Wait};
use openkeri::threshold::Threshold;
use openkeri::witness;
use serde_json::{json, Value};

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
const CREDENTIAL: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/keripy_registry_backers.json")).unwrap()
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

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

fn texts(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// An issuer with one key and no witnesses.
struct Issuer {
    pre: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    fn new(log: &mut Log) -> Self {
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
        log.process(signed(icp, &signer(1))).unwrap();
        issuer
    }

    /// Anchors a registry event in the issuer's log and gives the place of the anchoring event.
    fn anchor(&mut self, event: &Event, log: &mut Log) -> (u128, String) {
        let data = vec![seal(event.pre(), event.sn().unwrap(), event.said())];
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        log.process(signed(ixn, &signer(1))).unwrap();
        (self.sn, self.prior.clone())
    }
}

/// A registry event with the signatures of these backers, each at its place.
/// Writes the log to a store and opens it again: the same events, and the same ledger records.
fn log_reopens(log: &Log) -> Log {
    use openkeri::store::{Memory, Stored};
    let (_, store) = Stored::new(log.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = Log::open(&store).unwrap();
    for pre in log.identifiers() {
        let (was, is) = (log.kel(pre).unwrap(), again.kel(pre).unwrap());
        assert_eq!(
            is.replay().map(Result::unwrap).collect::<Vec<_>>(),
            was.replay().map(Result::unwrap).collect::<Vec<_>>(),
            "{pre}"
        );
        assert_eq!(is.state(), was.state(), "{pre}");
    }
    assert_eq!(again.escrowed().len(), log.escrowed().len());
    again
}

/// The same for the registries: each registry as it was, and as many events held waiting.
fn reopens(log: &Log, registries: &Registries) {
    use openkeri::store::{Memory, Stored};
    let log = log_reopens(log);
    let (_, store) = Stored::new(registries.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = Registries::open(&store, &log).unwrap();
    assert_eq!(
        again.identifiers().collect::<Vec<_>>(),
        registries.identifiers().collect::<Vec<_>>()
    );
    for id in registries.identifiers().map(Result::unwrap) {
        assert_eq!(
            format!("{:?}", again.registry(&id).unwrap()),
            format!("{:?}", registries.registry(&id).unwrap())
        );
    }
    assert_eq!(again.escrowed().count(), registries.escrowed().count());
}

fn backed(event: &Event, by: &[(u8, u32)]) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.witness_signatures = by
        .iter()
        .map(|(n, index)| backer(*n).sign_indexed(&event.raw, *index))
        .collect();
    message
}

// ---- registries with backers ----

#[test]
fn registry_events_with_backers_are_keripys_byte_for_byte() {
    let v = vectors();
    let raw = |set: &str, n: usize| v[set][n].as_str().unwrap().to_string();
    let issuer = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM";
    let b = texts(&[
        "EAvR3p8V95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc",
        "DBEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU",
        "DCxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw",
    ]);
    let vcp = |backers: &[String], threshold| {
        tel::registry_incept_backed(issuer, NONCE, backers, threshold)
    };
    assert_eq!(vcp(&[], None).unwrap().text(), raw("incept", 0));
    assert_eq!(
        tel::registry_incept(issuer, NONCE).unwrap().text(),
        raw("incept", 1)
    );
    assert_eq!(vcp(&b[..1], None).unwrap().text(), raw("incept", 2));
    assert_eq!(vcp(&b, None).unwrap().text(), raw("incept", 3));
    assert_eq!(vcp(&b[..1], Some(1)).unwrap().text(), raw("incept", 4));
    assert_eq!(vcp(&b, Some(2)).unwrap().text(), raw("incept", 5));
    refused(
        vcp(&[b[0].clone(), b[0].clone(), b[1].clone()], None),
        "twice",
    );
    refused(vcp(&b, Some(4)), "does not fit");
    refused(vcp(&[], Some(1)), "does not fit");

    let registry = "EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw";
    let prior = "EA2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg";
    let b = texts(&[
        "EBvR3p8V95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc",
        "DAEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU",
        "DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw",
    ]);
    let vrt = |sn, backers: &[String], cuts: &[String], adds: &[String], threshold| {
        tel::registry_rotate(registry, prior, sn, backers, cuts, adds, threshold)
    };
    assert_eq!(
        vrt(1, &[], &[], &[], None).unwrap().text(),
        raw("rotate", 0)
    );
    assert_eq!(
        vrt(3, &b[..1], &[], &[], None).unwrap().text(),
        raw("rotate", 1)
    );
    assert_eq!(vrt(4, &b, &[], &[], None).unwrap().text(), raw("rotate", 2));
    assert_eq!(
        vrt(4, &b, &b[1..2], &[], None).unwrap().text(),
        raw("rotate", 3)
    );
    assert_eq!(
        vrt(4, &b, &b[1..], &[], None).unwrap().text(),
        raw("rotate", 4)
    );
    assert_eq!(vrt(4, &b, &b, &[], None).unwrap().text(), raw("rotate", 5));
    assert_eq!(
        vrt(4, &b[1..], &[], &b[..1], None).unwrap().text(),
        raw("rotate", 6)
    );
    assert_eq!(
        vrt(4, &[], &[], &b, Some(2)).unwrap().text(),
        raw("rotate", 7)
    );
    assert_eq!(
        vrt(4, &b[..1], &[], &b[1..], Some(3)).unwrap().text(),
        raw("rotate", 8)
    );
    let two = [b[0].clone(), b[2].clone()];
    refused(vrt(4, &two, &b[1..2], &[], None), "is not a backer");
    refused(vrt(4, &two, &b[2..], &[], Some(2)), "does not fit");
    refused(vrt(0, &[], &[], &[], None), "follows the inception");
    refused(vrt(4, &b[1..], &[], &b[1..2], None), "a backer already");
    refused(vrt(4, &b[2..], &b[1..], &[], None), "is not a backer");
    refused(vrt(5, &[], &[], &b[1..], Some(3)), "does not fit");

    let credential = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM";
    let at = "EBpq06UecHwzy-K9FpNoRxCJp2wIGM9u2Edk-PLMZ1H4";
    let bis = tel::backed_issue(credential, registry, 3, at, DT).unwrap();
    assert_eq!(bis.text(), raw("backed", 0));
    let issuance = "EC2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg";
    let brv = tel::backed_revoke(credential, registry, 3, at, issuance, DT).unwrap();
    assert_eq!(brv.text(), raw("backed", 1));
    // Each is read back from its bytes.
    for text in [
        raw("incept", 3),
        raw("rotate", 8),
        raw("backed", 0),
        raw("backed", 1),
    ] {
        assert_eq!(Event::parse(&text).unwrap().text(), text);
    }
}

#[test]
fn a_registry_orphaned_by_a_recovery_opens_and_rolls_back() {
    // An issuer and a registry anchored by an interaction in its log.
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let pre = icp.pre().to_string();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    let vcp = tel::registry_incept(&pre, NONCE).unwrap();
    let anchor = interact(&pre, 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())]).unwrap();
    log.process(signed(anchor.clone(), &signer(1))).unwrap();
    let mut registries = Registries::new();
    registries.process(vcp.clone(), &log).unwrap();
    assert!(registries.registry(vcp.pre()).unwrap().is_some());

    // The issuer recovers: a rotation at sequence number 1 supersedes the interaction that
    // anchored the registry, and nothing re-anchors the registry in the recovered branch.
    let recovery = rotate_as(
        &Rotation {
            pre: pre.clone(),
            sn: 1,
            prior: icp.said().into(),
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
    assert_eq!(
        log.process(signed(recovery, &signer(2))).unwrap(),
        Outcome::Recovered(1)
    );

    // The registry's anchor is now among the superseded events, not the live log. Stored and
    // opened against the recovered log, the store must still open: the orphaned registry is
    // rolled back, not a reason to refuse the whole store. Before this fix, open errored and
    // the service could not restart.
    use openkeri::store::{Memory, Stored};
    let (_, store) = Stored::new(registries.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = Registries::open(&store, &log).unwrap();
    assert!(again.registry(vcp.pre()).unwrap().is_none());
    assert!(again.identifiers().next().is_none());
}

#[test]
fn a_registry_with_backers_takes_events_its_backers_sign() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(&mut log);
    let [b0, b1] = [0, 1].map(|n| backer(n).public_key());

    let vcp = tel::registry_incept_backed(&issuer.pre, NONCE, std::slice::from_ref(&b0), Some(1))
        .unwrap();
    let registry = vcp.pre().to_string();
    // Without its anchor the inception waits; anchored, it waits for its backer.
    assert_eq!(
        registries.receive(backed(&vcp, &[]), &log).unwrap(),
        tel::Outcome::Waits(Wait::Anchor)
    );
    issuer.anchor(&vcp, &mut log);
    registries.retry(&log);
    assert_eq!(registries.escrowed().next().unwrap().0, Wait::Backers);
    refused(
        registries.process(vcp.clone(), &log),
        "needs the signatures of 1 backers",
    );
    // A signature by a key that is not the backer's is refused.
    refused(
        registries.process_message(&backed(&vcp, &[(1, 0)]), &log),
        "backer 0 does not verify",
    );
    refused(
        registries.process_message(&backed(&vcp, &[(0, 1)]), &log),
        "the list in force has 1",
    );
    // The backer's signature, sent with a copy of the event, joins the one that waits.
    assert_eq!(
        registries.receive(backed(&vcp, &[(0, 0)]), &log).unwrap(),
        tel::Outcome::Accepted
    );
    assert_eq!(registries.escrowed().count(), 0);
    let held = registries.registry(&registry).unwrap().unwrap();
    assert!(!held.no_backers());
    assert_eq!(
        (held.backers(), held.threshold()),
        (std::slice::from_ref(&b0), 1)
    );

    // A rotation adds a backer. The new list signs it, each backer at its new place.
    let vrt = tel::registry_rotate(
        &registry,
        vcp.said(),
        1,
        std::slice::from_ref(&b0),
        &[],
        std::slice::from_ref(&b1),
        None,
    )
    .unwrap();
    let place = issuer.anchor(&vrt, &mut log);
    refused(
        registries.process_message(&backed(&vrt, &[(0, 0)]), &log),
        "needs the signatures of 2 backers",
    );
    let mut rotation = backed(&vrt, &[(0, 0), (1, 1)]);
    // The place of the anchoring event, where the message carries it, is the one checked.
    rotation.seal_source = Some((place.0, vcp.said().to_string()));
    refused(
        registries.process_message(&rotation, &log),
        "as its anchoring event",
    );
    rotation.seal_source = Some((
        place.0 - 1,
        log.kel(&issuer.pre)
            .unwrap()
            .event_at(place.0 - 1)
            .unwrap()
            .unwrap()
            .said()
            .to_string(),
    ));
    refused(
        registries.process_message(&rotation, &log),
        "does not anchor this registry event",
    );
    rotation.seal_source = Some(place.clone());
    registries.process_message(&rotation, &log).unwrap();
    let held = registries.registry(&registry).unwrap().unwrap();
    assert_eq!(held.backers(), [b0.clone(), b1.clone()]);
    assert_eq!(held.management().unwrap().len(), 2);
    assert_eq!(held.management().unwrap()[1].anchored_at, place.0);
    assert_eq!(held.management().unwrap()[1].signatures.len(), 2);

    // The simple events belong to a registry that states NB.
    let iss = tel::issue(CREDENTIAL, &registry, DT).unwrap();
    issuer.anchor(&iss, &mut log);
    refused(registries.process(iss, &log), "may have backers");

    // An issuance names the management event in force; that event's backers sign it.
    let wrong = tel::backed_issue(CREDENTIAL, &registry, 1, vcp.said(), DT).unwrap();
    issuer.anchor(&wrong, &mut log);
    refused(
        registries.process_message(&backed(&wrong, &[(0, 0), (1, 1)]), &log),
        "'ra' names",
    );
    let bis = tel::backed_issue(CREDENTIAL, &registry, 1, vrt.said(), DT).unwrap();
    assert_eq!(
        registries
            .receive(backed(&bis, &[(0, 0), (1, 1)]), &log)
            .unwrap(),
        tel::Outcome::Waits(Wait::Anchor)
    );
    let issued = issuer.anchor(&bis, &mut log);
    registries.retry(&log);
    assert_eq!(
        registries.status(&registry, CREDENTIAL).unwrap(),
        Status::Issued {
            anchored_at: issued.0
        }
    );
    assert_eq!(
        registries
            .registry(&registry)
            .unwrap()
            .unwrap()
            .signatures(CREDENTIAL)
            .unwrap()[0]
            .len(),
        2
    );

    // A second rotation cuts the first backer. A revocation that names the earlier management
    // event is signed by that event's backers; one that names the later, by the one left.
    let cut = tel::registry_rotate(
        &registry,
        vrt.said(),
        2,
        &[b0.clone(), b1.clone()],
        std::slice::from_ref(&b0),
        &[],
        None,
    )
    .unwrap();
    issuer.anchor(&cut, &mut log);
    registries
        .process_message(&backed(&cut, &[(1, 0)]), &log)
        .unwrap();
    assert_eq!(
        registries.registry(&registry).unwrap().unwrap().backers(),
        std::slice::from_ref(&b1)
    );
    let brv = tel::backed_revoke(CREDENTIAL, &registry, 2, cut.said(), bis.said(), DT).unwrap();
    let revoked = issuer.anchor(&brv, &mut log);
    refused(
        registries.process_message(&backed(&brv, &[(0, 0)]), &log),
        "backer 0 does not verify",
    );
    registries
        .process_message(&backed(&brv, &[(1, 0)]), &log)
        .unwrap();
    assert_eq!(
        registries.status(&registry, CREDENTIAL).unwrap(),
        Status::Revoked {
            issued_at: issued.0,
            revoked_at: revoked.0
        }
    );
    // A receipt by the backer's key counts as its signature does.
    let other = "EFBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";
    let second = tel::backed_issue(other, &registry, 2, cut.said(), DT).unwrap();
    issuer.anchor(&second, &mut log);
    let mut message = Message::new(second.clone(), vec![]);
    message.receipts = vec![(b1.clone(), backer(1).sign(&second.raw))];
    registries.process_message(&message, &log).unwrap();
    assert!(matches!(
        registries.status(&registry, other).unwrap(),
        Status::Issued { .. }
    ));
    reopens(&log, &registries);
}

#[test]
fn a_witness_backs_a_registry_that_names_it() {
    let mut w = witness::Witness::new(backer(0)).unwrap();
    let mut issuer = Issuer::new(&mut w.log);
    let [b0, b1] = [0, 1].map(|n| backer(n).public_key());
    assert_eq!(w.pre(), b0);
    let vcp = tel::registry_incept_backed(&issuer.pre, NONCE, &[b0.clone(), b1.clone()], Some(2))
        .unwrap();
    let registry = vcp.pre().to_string();

    // Before the issuer's log anchors it, the witness holds the inception and signs nothing.
    assert_eq!(
        w.back_registry(backed(&vcp, &[])).unwrap(),
        (tel::Outcome::Waits(Wait::Anchor), None)
    );
    issuer.anchor(&vcp, &mut w.log);
    w.retry_registries();
    // Anchored, it lacks only its backers: the witness signs at its place in the list.
    let (outcome, signed) = w.back_registry(backed(&vcp, &[])).unwrap();
    assert_eq!(outcome, tel::Outcome::Waits(Wait::Backers));
    let signed = signed.unwrap();
    assert_eq!(signed.event, vcp);
    let [signature] = &signed.witness_signatures[..] else {
        panic!("one signature")
    };
    assert_eq!(signature.index, 0);
    assert!(openkeri::keys::verify(&b0, &vcp.raw, &signature.raw).unwrap());
    // The other backer's signature, sent to the witness, completes the event; sent again, the
    // witness gives its signature again.
    let (outcome, again) = w.back_registry(backed(&vcp, &[(1, 1)])).unwrap();
    assert_eq!(outcome, tel::Outcome::Accepted);
    assert_eq!(again.unwrap().witness_signatures, signed.witness_signatures);
    assert_eq!(
        w.back_registry(backed(&vcp, &[])).unwrap().1.unwrap(),
        signed
    );
    assert_eq!(
        w.tel
            .registry(&registry)
            .unwrap()
            .unwrap()
            .management()
            .unwrap()[0]
            .signatures
            .len(),
        2
    );

    // An issuance is signed against the backers of the management event its 'ra' names.
    let bis = tel::backed_issue(CREDENTIAL, &registry, 0, vcp.said(), DT).unwrap();
    assert_eq!(w.back_registry(backed(&bis, &[])).unwrap().1, None);
    issuer.anchor(&bis, &mut w.log);
    let (outcome, signed) = w.back_registry(backed(&bis, &[])).unwrap();
    assert_eq!(outcome, tel::Outcome::Waits(Wait::Backers));
    assert_eq!(signed.unwrap().witness_signatures[0].index, 0);
    assert_eq!(
        w.back_registry(backed(&bis, &[(1, 1)])).unwrap().0,
        tel::Outcome::Accepted
    );

    // A rotation that cuts the witness is not signed by it, and one that adds it back is,
    // at its new place.
    let cut = tel::registry_rotate(
        &registry,
        vcp.said(),
        1,
        &[b0.clone(), b1.clone()],
        std::slice::from_ref(&b0),
        &[],
        Some(1),
    )
    .unwrap();
    issuer.anchor(&cut, &mut w.log);
    assert_eq!(
        w.back_registry(backed(&cut, &[])).unwrap(),
        (tel::Outcome::Waits(Wait::Backers), None)
    );
    assert_eq!(
        w.back_registry(backed(&cut, &[(1, 0)])).unwrap().0,
        tel::Outcome::Accepted
    );
    let add = tel::registry_rotate(
        &registry,
        cut.said(),
        2,
        std::slice::from_ref(&b1),
        &[],
        std::slice::from_ref(&b0),
        Some(2),
    )
    .unwrap();
    issuer.anchor(&add, &mut w.log);
    let (_, signed) = w.back_registry(backed(&add, &[])).unwrap();
    assert_eq!(signed.unwrap().witness_signatures[0].index, 1);

    // A registry that does not name the witness is held and not signed.
    let other = tel::registry_incept_backed(
        &issuer.pre,
        "0AAAAAAAAAAAAAAAAAAAAAAA",
        std::slice::from_ref(&b1),
        Some(1),
    )
    .unwrap();
    issuer.anchor(&other, &mut w.log);
    assert_eq!(
        w.back_registry(backed(&other, &[])).unwrap(),
        (tel::Outcome::Waits(Wait::Backers), None)
    );
    // A witness that serves a list backs only the registries of the issuers on it.
    w.serve_only(Some(vec!["Enot-this-issuer".into()]));
    let third = tel::registry_incept_backed(
        &issuer.pre,
        "0ABAAAAAAAAAAAAAAAAAAAAA",
        std::slice::from_ref(&b0),
        Some(1),
    )
    .unwrap();
    issuer.anchor(&third, &mut w.log);
    assert_eq!(
        w.back_registry(backed(&third, &[])).unwrap(),
        (tel::Outcome::Waits(Wait::Backers), None)
    );
    w.serve_only(None);
    assert_eq!(
        w.back_registry(backed(&third, &[])).unwrap().0,
        tel::Outcome::Accepted
    );
}

#[test]
fn registry_rotation_and_backed_events_keep_their_rules() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(&mut log);
    let b0 = backer(0).public_key();

    // A registry that states NB has no rotation and no backed events.
    let plain = tel::registry_incept(&issuer.pre, NONCE).unwrap();
    issuer.anchor(&plain, &mut log);
    registries.process(plain.clone(), &log).unwrap();
    assert!(registries
        .registry(plain.pre())
        .unwrap()
        .unwrap()
        .no_backers());
    let vrt = tel::registry_rotate(
        plain.pre(),
        plain.said(),
        1,
        &[],
        &[],
        std::slice::from_ref(&b0),
        None,
    )
    .unwrap();
    issuer.anchor(&vrt, &mut log);
    refused(
        registries.process_message(&backed(&vrt, &[(0, 0)]), &log),
        "no backers to rotate",
    );
    let bis = tel::backed_issue(CREDENTIAL, plain.pre(), 0, plain.said(), DT).unwrap();
    issuer.anchor(&bis, &mut log);
    refused(registries.process(bis, &log), "states 'NB'");

    // A registry made without NB and with no backers can be given them.
    let open = tel::registry_incept_backed(
        &issuer.pre,
        "AAxfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
        &[],
        None,
    )
    .unwrap();
    issuer.anchor(&open, &mut log);
    registries.process(open.clone(), &log).unwrap();
    let registry = open.pre().to_string();
    // A rotation follows the event before it.
    let ahead = tel::registry_rotate(
        &registry,
        open.said(),
        2,
        &[],
        &[],
        std::slice::from_ref(&b0),
        None,
    )
    .unwrap();
    issuer.anchor(&ahead, &mut log);
    assert_eq!(
        registries.receive(backed(&ahead, &[(0, 0)]), &log).unwrap(),
        tel::Outcome::Waits(Wait::Prior)
    );
    let stray = tel::registry_rotate(
        &registry,
        plain.said(),
        1,
        &[],
        &[],
        std::slice::from_ref(&b0),
        None,
    )
    .unwrap();
    issuer.anchor(&stray, &mut log);
    refused(
        registries.process_message(&backed(&stray, &[(0, 0)]), &log),
        "as prior",
    );
    let vrt = tel::registry_rotate(
        &registry,
        open.said(),
        1,
        &[],
        &[],
        std::slice::from_ref(&b0),
        None,
    )
    .unwrap();
    issuer.anchor(&vrt, &mut log);
    registries
        .process_message(&backed(&vrt, &[(0, 0)]), &log)
        .unwrap();
    // The one that was ahead named another prior and is dropped when its turn comes.
    assert_eq!(registries.escrowed().count(), 0);
    assert_eq!(
        registries
            .registry(&registry)
            .unwrap()
            .unwrap()
            .management()
            .unwrap()
            .len(),
        2
    );
    // An event already held is accepted again; another at its place is refused.
    registries
        .process_message(&backed(&vrt, &[(0, 0)]), &log)
        .unwrap();
    let again = tel::registry_rotate(
        &registry,
        open.said(),
        1,
        &[],
        &[],
        std::slice::from_ref(&b0),
        Some(1),
    )
    .unwrap();
    assert_eq!(again, vrt);
    let other = tel::registry_rotate(
        &registry,
        open.said(),
        1,
        &[],
        &[],
        &[backer(5).public_key()],
        None,
    )
    .unwrap();
    issuer.anchor(&other, &mut log);
    refused(
        registries.process_message(&backed(&other, &[(5, 0)]), &log),
        "another management event",
    );

    // A backed issuance waits for the management event it names, and a revocation for its issuance.
    let early = tel::backed_issue(CREDENTIAL, &registry, 2, open.said(), DT).unwrap();
    issuer.anchor(&early, &mut log);
    assert_eq!(
        registries.receive(backed(&early, &[(0, 0)]), &log).unwrap(),
        tel::Outcome::Waits(Wait::Registry)
    );
    let bis = tel::backed_issue(
        "EGBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU",
        &registry,
        1,
        vrt.said(),
        DT,
    )
    .unwrap();
    let brv = tel::backed_revoke(bis.pre(), &registry, 1, vrt.said(), bis.said(), DT).unwrap();
    issuer.anchor(&brv, &mut log);
    assert_eq!(
        registries.receive(backed(&brv, &[(0, 0)]), &log).unwrap(),
        tel::Outcome::Waits(Wait::Prior)
    );
    issuer.anchor(&bis, &mut log);
    assert_eq!(
        registries.receive(backed(&bis, &[(0, 0)]), &log).unwrap(),
        tel::Outcome::Accepted
    );
    assert!(matches!(
        registries.status(&registry, bis.pre()).unwrap(),
        Status::Revoked { .. }
    ));
    // An issuance that names one registry in `ii` and another in `ra` is refused.
    let mut ked = bis.ked.clone();
    ked.insert("ii".into(), json!(plain.pre()));
    ked.insert("d".into(), json!(""));
    let crossed = Event::from_sad(openkeri::said::saidify(&ked, &["d"]).unwrap()).unwrap();
    refused(
        registries.process(crossed, &log),
        "one registry in 'ii' and another in 'ra'",
    );
    reopens(&log, &registries);
}

#[test]
fn a_credential_named_by_another_identifier_carries_its_digest() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(&mut log);
    let b0 = backer(0).public_key();
    let name = "EHBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";

    let plain = tel::registry_incept(&issuer.pre, NONCE).unwrap();
    issuer.anchor(&plain, &mut log);
    registries.process(plain.clone(), &log).unwrap();
    let iis = tel::with_digest(&tel::issue(name, plain.pre(), DT).unwrap(), CREDENTIAL).unwrap();
    assert_eq!(iis.ilk(), "iis");
    let labels: Vec<&str> = iis.ked.keys().map(String::as_str).collect();
    assert_eq!(labels, ["v", "t", "d", "i", "vi", "s", "ri", "dt"]);
    assert_eq!(Event::parse(&iis.text()).unwrap(), iis);
    issuer.anchor(&iis, &mut log);
    registries.process(iis.clone(), &log).unwrap();
    assert_eq!(
        registries.digest_of(plain.pre(), name).unwrap().as_deref(),
        Some(CREDENTIAL)
    );
    // The revocation is of the same kind and holds the same digest.
    let rev = tel::revoke(name, plain.pre(), iis.said(), DT).unwrap();
    issuer.anchor(&rev, &mut log);
    refused(registries.process(rev.clone(), &log), "same kind");
    let stray = tel::with_digest(&rev, "EIBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU").unwrap();
    issuer.anchor(&stray, &mut log);
    refused(registries.process(stray, &log), "another credential digest");
    let irv = tel::with_digest(&rev, CREDENTIAL).unwrap();
    issuer.anchor(&irv, &mut log);
    registries.process(irv, &log).unwrap();
    assert!(matches!(
        registries.status(plain.pre(), name).unwrap(),
        Status::Revoked { .. }
    ));

    // The same with backers.
    let vcp = tel::registry_incept_backed(
        &issuer.pre,
        "AAxfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
        &[b0],
        None,
    )
    .unwrap();
    issuer.anchor(&vcp, &mut log);
    registries
        .process_message(&backed(&vcp, &[(0, 0)]), &log)
        .unwrap();
    let ibs = tel::with_digest(
        &tel::backed_issue(name, vcp.pre(), 0, vcp.said(), DT).unwrap(),
        CREDENTIAL,
    )
    .unwrap();
    issuer.anchor(&ibs, &mut log);
    refused(
        registries.process(ibs.clone(), &log),
        "needs the signatures",
    );
    registries
        .process_message(&backed(&ibs, &[(0, 0)]), &log)
        .unwrap();
    let ibr = tel::with_digest(
        &tel::backed_revoke(name, vcp.pre(), 0, vcp.said(), ibs.said(), DT).unwrap(),
        CREDENTIAL,
    )
    .unwrap();
    assert_eq!(ibr.ilk(), "ibr");
    issuer.anchor(&ibr, &mut log);
    registries
        .process_message(&backed(&ibr, &[(0, 0)]), &log)
        .unwrap();
    assert!(matches!(
        registries.status(vcp.pre(), name).unwrap(),
        Status::Revoked { .. }
    ));
    refused(
        tel::with_digest(&vcp, CREDENTIAL),
        "no form that carries a digest",
    );
    refused(
        tel::with_digest(&rev, &signer(1).public_key()),
        "is not a digest",
    );
    reopens(&log, &registries);
}

#[test]
fn registry_events_travel_with_their_attachments() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(&mut log);
    let vcp =
        tel::registry_incept_backed(&issuer.pre, NONCE, &[backer(0).public_key()], None).unwrap();
    let place = issuer.anchor(&vcp, &mut log);
    let mut message = backed(&vcp, &[(0, 0)]);
    message.seal_source = Some(place);
    let stream = message.encode().unwrap();
    let read = Message::parse_stream(&stream).unwrap();
    assert_eq!(read, [message]);
    registries.process_message(&read[0], &log).unwrap();
    assert!(registries.registry(vcp.pre()).unwrap().is_some());
    reopens(&log, &registries);
}

// ---- ledger registrar backers ----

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
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    }
}

#[test]
fn a_registrar_supports_an_event_by_anchoring_it_on_its_ledger() {
    let metadata = registrar::describe(vec![
        ("ledger", json!("example-ledger")),
        (
            "address",
            json!("0x52908400098527886E0F7030069857D2E4169EE7"),
        ),
        ("url", json!("https://registrar.example/")),
    ])
    .unwrap();
    let block = metadata["d"].as_str().unwrap();
    let icp = incept(&registered(&[0, 1, 2], 2, block)).unwrap();
    let pre = icp.pre().to_string();
    let [r0, r1, r2] = [0, 1, 2].map(|n| backer(n).public_key());

    // A validator holds the event until two registrars have anchored it.
    let mut validator = Log::new();
    assert_eq!(
        validator
            .receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    // The registrar's part: it takes a local event and gives the entry to write on its ledger.
    refused(
        Registrar::new(&signer(1).public_key()).map(|_| ()),
        "cannot rotate",
    );
    let mut first = Registrar::new(&r0).unwrap();
    refused(
        first.register(signed(icp.clone(), &signer(9)), Source::Local),
        "does not verify",
    );
    assert_eq!(
        first
            .register(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Registered::Waits(Escrow::Misfit)
    );
    let entry = match first
        .register(signed(icp.clone(), &signer(1)), Source::Local)
        .unwrap()
    {
        Registered::Anchor(entry) => entry,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        entry,
        Entry {
            pre: pre.clone(),
            sn: 0,
            said: icp.said().into()
        }
    );
    first.anchored(&entry).unwrap();
    assert!(first.log.on_ledger(&pre, icp.said(), &r0).unwrap());
    assert_eq!(
        witness::tally(&first.log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        1
    );
    // Another event, for the validator to be told of below.
    let other = incept(&Inception {
        next: vec![key_digest(&signer(7).public_key())],
        ..registered(&[0, 1, 2], 2, block)
    })
    .unwrap();
    assert_ne!(other.said(), icp.said());

    // The validator reads the ledgers and tells its log what it found.
    validator.anchored_on_ledger(&pre, icp.said(), &r0).unwrap();
    assert!(validator.kel(&pre).is_none());
    // An anchoring by an identifier that is not one of the registrars does not count.
    validator
        .anchored_on_ledger(&pre, icp.said(), &backer(9).public_key())
        .unwrap();
    assert!(validator.kel(&pre).is_none());
    // Nor does one of another event.
    validator
        .anchored_on_ledger(&pre, other.said(), &r1)
        .unwrap();
    assert!(validator.kel(&pre).is_none());
    validator.anchored_on_ledger(&pre, icp.said(), &r2).unwrap();
    let tally = witness::tally(&validator, &pre, 0).unwrap().unwrap();
    assert_eq!(
        (tally.receipts, tally.threshold, tally.witnesses),
        (2, 2, 3)
    );
    assert!(witness::agreed(&validator, &pre, 0, None).unwrap());
    assert!(!witness::agreed(&validator, &pre, 0, Some(3)).unwrap());

    // A registrar that is not named gives no entry.
    let mut outside = Registrar::new(&backer(9).public_key()).unwrap();
    outside
        .log
        .anchored_on_ledger(&pre, icp.said(), &r0)
        .unwrap();
    outside
        .log
        .anchored_on_ledger(&pre, icp.said(), &r1)
        .unwrap();
    assert_eq!(
        outside
            .register(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
        Registered::NotRegistrar
    );

    // The seal that counts for a registrar is the first in the event, and it names the metadata.
    assert_eq!(registrar::seal(&icp, &r1).as_deref(), Some(block));
    assert_eq!(registrar::seal(&icp, &backer(9).public_key()), None);
    assert_eq!(
        registrar::designation(&validator, &pre, &r1).unwrap(),
        Some((0, block.to_string()))
    );
    assert_eq!(
        registrar::designation(&validator, &pre, &backer(9).public_key()).unwrap(),
        None
    );
    let heading = Heading {
        sender: &pre,
        dt: DT,
        route: "/registrar/metadata",
    };
    let bare = registrar::announce(heading, &metadata, Format::v2(Kind::Json)).unwrap();
    assert_eq!(bare.ilk(), "bar");
    assert_eq!(registrar::metadata(&bare, block).unwrap(), metadata);
    refused(registrar::metadata(&bare, icp.said()), "is not the block");
    let mut forged = metadata.clone();
    forged.insert("url".into(), json!("https://elsewhere.example/"));
    let heading = Heading {
        sender: &pre,
        dt: DT,
        route: "/registrar/metadata",
    };
    let bare = registrar::announce(heading, &forged, Format::v2(Kind::Json)).unwrap();
    refused(
        registrar::metadata(&bare, block),
        "is not the digest of the block",
    );
    log_reopens(&validator);
}

#[test]
fn a_log_moves_between_witnesses_and_registrars() {
    let block = registrar::describe(vec![("ledger", json!("example-ledger"))]).unwrap();
    let block = block["d"].as_str().unwrap();
    let second = registrar::describe(vec![("ledger", json!("another-ledger"))]).unwrap();
    let second = second["d"].as_str().unwrap();
    let r0 = backer(0).public_key();
    // Two seals for one registrar in one event: the first counts.
    let mut terms = registered(&[0], 1, block);
    terms
        .data
        .push(Seal::backer(&r0, second).unwrap().to_json());
    let icp = openkeri::event::incept_as(&terms, Format::v2(Kind::Json)).unwrap();
    let pre = icp.pre().to_string();
    assert_eq!(registrar::seal(&icp, &r0).as_deref(), Some(block));
    let mut log = Log::new();
    log.anchored_on_ledger(&pre, icp.said(), &r0).unwrap();
    assert_eq!(
        log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Accepted
    );

    // NRB: the backers are witnesses again, and an anchoring on a ledger no longer counts.
    let w = backer(3).public_key();
    let rot = rotate_as(
        &Rotation {
            pre: pre.clone(),
            sn: 1,
            prior: icp.said().into(),
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(3).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 1,
            cuts: vec![r0.clone()],
            adds: vec![w.clone()],
            data: vec![],
            delegated: false,
            config: vec!["NRB".into()],
        },
        Format::v2(Kind::Json),
    )
    .unwrap();
    let rotation = signed(rot.clone(), &signer(2));
    log.anchored_on_ledger(&pre, rot.said(), &w).unwrap();
    assert_eq!(
        log.receive(rotation.clone(), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    let mut receipted = rotation;
    receipted.witness_signatures = vec![backer(3).sign_indexed(&rot.raw, 0)];
    assert_eq!(
        log.receive(receipted, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(!log.kel(&pre).unwrap().state().unwrap().registrar_backers);
    assert_eq!(registrar::designation(&log, &pre, &r0).unwrap(), None);
    log_reopens(&log);
}
