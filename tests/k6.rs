//! Roadmap row K6: ACDC complete, on the version 2 shape. The registry of
//! the specification with blinded state, the aggregate section and selective
//! disclosure, partial disclosure and expansion, section messages, metadata
//! credentials, edge groups and operators, rules, schema validation,
//! issuance with no registry, bulk issuance, and nonces derived from a salt.
//! The vectors are the examples of the ACDC specification.

use openkeri::acdc::{credential_as, Credential, EdgeNode, Section, Terms};
use openkeri::bulk;
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Blinded, State, Transaction};
use openkeri::said::Kind;
use openkeri::salt::{self, Tier};
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::tel::{self, Status};
use openkeri::verify::{self, Held, Report};
use serde_json::{json, Value};

const DT: &str = "2026-12-06T10:00:00.000000+00:00";
const SALT: &[u8] = b"acdcspecworkexam";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/acdc_spec_k6.json")).unwrap()
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn spec_credential(name: &str) -> Credential {
    Credential::parse(vectors()["credentials"][name].as_str().unwrap()).unwrap()
}

fn spec_schema(id: &str) -> serde_json::Map<String, Value> {
    texts(&vectors()["schemas"])
        .iter()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .find(|s| s["$id"] == id)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

// ---- nonces from a salt ----

#[test]
fn a_salt_stretches_to_the_keys_of_the_specification() {
    // The specification derives its example keys from this salt at the paths `0` and `1`.
    for (path, key) in [
        ("0", "DA8-J0EW88RMYqtUHQDqT4q2YH2iBFlW8HobHKV74yi_"),
        ("1", "DLe4uewytqfqa4NB4AntNKBZ61I0TYcgMz-FSz1V9qeM"),
    ] {
        let seed: [u8; 32] = salt::stretch(SALT, path, Tier::Test, 32).unwrap()[..]
            .try_into()
            .unwrap();
        assert_eq!(Signer::from_seed(&seed, true).public_key(), key);
    }
    // A nonce is 32 bytes under the code `a`, the same for the same salt and path.
    let nonce = salt::nonce(SALT, "1", Tier::Test).unwrap();
    assert!(nonce.starts_with('a') && nonce.len() == 44 && salt::is_nonce(&nonce));
    assert_eq!(nonce, registry::blind(SALT, 1, Tier::Test).unwrap());
    assert_ne!(nonce, salt::nonce(SALT, "2", Tier::Test).unwrap());
    // The real tiers run, and give another nonce.
    assert_ne!(nonce, salt::nonce(SALT, "1", Tier::Low).unwrap());
    // A path number is lowercase hex with no leading zeros.
    assert_eq!(salt::index(10), "a");
    assert_eq!(salt::index(255), "ff");
    assert_eq!(
        salt::raw("0ABhY2Rjc3BlY3dvcmtyYXcw").unwrap().as_slice(),
        b"acdcspecworkraw0"
    );
    assert!(salt::stretch(b"short", "0", Tier::Test, 32).is_err());
}

// ---- the registry ----

#[test]
fn the_specifications_registry_events_read_and_are_made_again() {
    let events = texts(&vectors()["events"]);
    assert_eq!(events.len(), 14);
    for text in &events {
        let event = Transaction::parse(text).unwrap();
        let f = |label: &str| event.sad[label].as_str().unwrap().to_string();
        let format = Format::v2(Kind::Json);
        let again = match event.ilk() {
            "rip" => registry::incept(&f("i"), &f("u"), &f("dt"), format),
            "upd" => registry::update(
                &f("rd"),
                event.sn(),
                &f("p"),
                &f("dt"),
                &f("td"),
                &f("ts"),
                format,
            ),
            _ => registry::blind_update(&f("rd"), event.sn(), &f("p"), &f("dt"), &f("b"), format),
        }
        .unwrap();
        assert_eq!(String::from_utf8(again.raw.clone()).unwrap(), *text);

        // The same event in the CESR-native form reads back to the same fields.
        let native = match event.ilk() {
            "rip" => registry::incept(&f("i"), &f("u"), &f("dt"), Format::v2(Kind::Cesr)),
            "upd" => registry::update(
                &f("rd"),
                event.sn(),
                &f("p"),
                &f("dt"),
                &f("td"),
                &f("ts"),
                Format::v2(Kind::Cesr),
            ),
            _ => registry::blind_update(
                &f("rd"),
                event.sn(),
                &f("p"),
                &f("dt"),
                &f("b"),
                Format::v2(Kind::Cesr),
            ),
        }
        .unwrap();
        let text = String::from_utf8(native.raw.clone()).unwrap();
        assert!(text.starts_with("-F"), "{text}");
        assert_eq!(Transaction::parse(&text).unwrap(), native);
        assert_eq!(native.sad["dt"], event.sad["dt"]);
        assert_eq!(native.sn(), event.sn());
    }

    // A changed field breaks the digest; a field out of place, a bad date and a number that is
    // not plain hex are refused.
    let rip = &events[0];
    assert!(Transaction::parse(&rip.replace("17:5", "18:5")).is_err());
    let sad = Transaction::parse(rip).unwrap().sad;
    let remade = |change: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut sad = sad.clone();
        change(&mut sad);
        let sad = openkeri::said::saidify_in(Kind::Json, &sad, &["d"], "E").unwrap();
        Transaction::from_sad(sad).unwrap_err().to_string()
    };
    assert!(remade(&|s| s["dt"] = json!("2025-07-04T17:52:00Z")).contains("date"));
    assert!(remade(&|s| s["n"] = json!("1")).contains("sequence number 0"));
    assert!(remade(&|s| s["u"] = json!("")).contains("nonce"));
    assert!(remade(&|s| {
        let dt = s.remove("dt").unwrap();
        s.insert("x".into(), dt);
    })
    .contains("in that order"));
}

#[test]
fn blinded_blocks_match_the_specification() {
    let v = vectors();
    let attachments = texts(&v["attachments"]);
    assert_eq!(attachments.len(), 6);
    let acdc = "EP-iKGmXD-iZu3RhVA2FTI-dOdX50bRBV3VDCy-peOtv";

    // The placeholder, the issuance and the revocation of the specification's blinded registry.
    let cases = [
        (
            "aG1lSjdJSNl7TiroPl67Uqzd5eFvzmr6bPlL7Lh4ukv8",
            "",
            "",
            "ECVr7QWEp_aqVQuz4yprRFXVxJ-9uWLx_d6oDinlHU6J",
        ),
        (
            "aLfCdNAnc-0P2SiruarZSajXiUWu5iU2VfQahvpNCyzB",
            acdc,
            "issued",
            "EItpXDP26bvHIRZ0GrJwhOIR5lLEaviFcIxFodP6IJ8N",
        ),
        (
            "aGx7b16vGHVPT56tX30kYOEzTwiVY4aabc4k9AawYyZG",
            acdc,
            "revoked",
            "EJakqLgla7ip4dygsRxRX3p3oYfAugvR6pm7zQByL0XO",
        ),
    ];
    for (n, (u, td, ts, d)) in cases.iter().enumerate() {
        let block = Blinded::new(u, td, ts).unwrap();
        assert_eq!(block.d, *d);
        assert_eq!(block.attachment().unwrap(), attachments[n]);
        assert_eq!(Blinded::read(&attachments[n]).unwrap(), vec![block.clone()]);
        // Whoever has the nonce finds the state by trying each one against the published digest.
        let found = registry::unblind(d, u, &[acdc], &["issued", "revoked"], None).unwrap();
        assert_eq!(found, block);
        assert!(registry::unblind(
            d,
            cases[(n + 1) % 3].0,
            &[acdc],
            &["issued", "revoked"],
            None
        )
        .is_none());
    }

    // The bound blocks: a placeholder, an issuance bound to the recipient's event 1, a revocation
    // bound to its event 8.
    let placeholder = Blinded::bound(
        "aJxtoz6qVeJxPCZvP-qBJifRfIxP3itQBVAAu7JJHxMa",
        "",
        "",
        0,
        "",
    )
    .unwrap();
    assert_eq!(
        placeholder.d,
        "EFaQ00QW-ZeoMxE9baWcpJbAFXrs5h0ya-wpKnHvMQ0c"
    );
    assert_eq!(placeholder.attachment().unwrap(), attachments[3]);
    let issued = Blinded::bound(
        "aKNPEY4_60x6vUx2g5_5kAoJTn0RDspR04Ql8ecNyTkO",
        acdc,
        "issued",
        1,
        "EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv",
    )
    .unwrap();
    assert_eq!(issued.d, "EOhIBudxqPL1KP3PmJidkTHXtkneortJX4ygMcoC3p57");
    assert_eq!(issued.attachment().unwrap(), attachments[4]);
    let revoked = &Blinded::read(&attachments[5]).unwrap()[0];
    assert_eq!(revoked.ts, "revoked");
    assert_eq!(
        revoked.bound,
        Some((
            8,
            "EDeCPBTHAt75Acgi9PfEciHFnc1r2DKAno3s9_QIYrXk".to_string()
        ))
    );
    assert_eq!(
        registry::unblind(
            &revoked.d,
            &revoked.u,
            &[acdc],
            &["issued", "revoked"],
            Some((8, "EDeCPBTHAt75Acgi9PfEciHFnc1r2DKAno3s9_QIYrXk"))
        )
        .as_ref(),
        Some(revoked)
    );

    // The lifecycle example: the block's digest is the `b` of the event that publishes it.
    let lifecycle: Value = serde_json::from_str(v["blinded_lifecycle"].as_str().unwrap()).unwrap();
    let f = |l: &str| lifecycle[l].as_str().unwrap();
    let block = Blinded::new(f("u"), f("td"), f("ts")).unwrap();
    assert_eq!(block.d, f("d"));
    assert!(texts(&v["events"])
        .iter()
        .any(|e| e.contains(&format!("\"b\":\"{}\"", block.d))));

    // Several blocks in one group; a changed block is refused; the kinds do not mix.
    let both = Blinded::attach(&[
        block.clone(),
        Blinded::new(cases[1].0, acdc, "issued").unwrap(),
    ])
    .unwrap();
    assert_eq!(Blinded::read(&both).unwrap().len(), 2);
    assert!(Blinded::read(&attachments[1].replace("0Missued", "Yrevoked")).is_err());
    assert!(Blinded::attach(&[block, issued]).is_err());
}

// ---- parties for the checks that need a log ----

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

struct Party {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(key: u8, log: &mut Log) -> Self {
        let icp = incept(&Inception::single(
            &signer(key).public_key(),
            &key_digest(&signer(key + 1).public_key()),
        ))
        .unwrap();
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

    /// Anchors seals in an interaction event and gives that event's sequence number.
    fn anchor(&mut self, seals: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(ixn, log);
        self.sn
    }

    fn terms(&self, registry: Option<&str>, recipient: Option<&str>) -> Terms {
        Terms {
            issuer: self.pre.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            registry: registry.map(String::from),
            recipient: recipient.map(String::from),
            nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
            dt: DT.into(),
            data: json!({ "name": "Sunspot College" })
                .as_object()
                .unwrap()
                .clone(),
            ..Terms::default()
        }
    }

    /// A credential with no registry, issued by a seal of its digest in the log.
    fn issue(&mut self, terms: &Terms, log: &mut Log) -> Credential {
        let made = credential_as(terms, Format::v2(Kind::Json)).unwrap();
        self.anchor(vec![Seal::digest(made.said()).unwrap().to_json()], log);
        made
    }
}

struct World {
    log: Log,
    v1: tel::Registries,
    states: registry::Registries,
    held: Vec<Credential>,
    schemas: Vec<Value>,
}

impl World {
    fn new() -> Self {
        Self {
            log: Log::new(),
            v1: tel::Registries::new(),
            states: registry::Registries::new(),
            held: vec![],
            schemas: vec![],
        }
    }

    fn report(&self, credential: &Credential, with_schemas: bool) -> Report {
        let credentials = |said: &str| self.held.iter().find(|c| c.said() == said).cloned();
        let schemas = |said: &str| self.schemas.iter().find(|s| s["$id"] == said).cloned();
        verify::credential_with(
            credential,
            &Held {
                log: &self.log,
                registries: &self.v1,
                states: &self.states,
                credentials: &credentials,
                schemas: if with_schemas { Some(&schemas) } else { None },
            },
        )
    }

    /// Writes the log and both kinds of registry to a store, opens them again, and holds
    /// each registry to what it was.
    fn reopens(&self) {
        use openkeri::store::{Memory, Scoped, Stored};
        let (_, log) = Stored::new(self.log.clone(), Memory::new())
            .unwrap()
            .into_parts();
        let (_, v1) = Stored::new(self.v1.clone(), Scoped::new(Memory::new(), "v1"))
            .unwrap()
            .into_parts();
        let (_, states) = Stored::new(self.states.clone(), Memory::new())
            .unwrap()
            .into_parts();
        let log = Log::open(&log).unwrap();
        let again = tel::Registries::open(&v1, &log).unwrap();
        assert_eq!(
            again.identifiers().collect::<Vec<_>>(),
            self.v1.identifiers().collect::<Vec<_>>()
        );
        for id in self.v1.identifiers().map(Result::unwrap) {
            assert_eq!(
                format!("{:?}", again.registry(&id).unwrap()),
                format!("{:?}", self.v1.registry(&id).unwrap())
            );
        }
        let again = registry::Registries::open(&states, &log).unwrap();
        assert_eq!(
            again.identifiers().collect::<Vec<_>>(),
            self.states.identifiers().collect::<Vec<_>>()
        );
        for rd in self.states.identifiers().map(Result::unwrap) {
            assert_eq!(
                format!("{:?}", again.registry(&rd).unwrap()),
                format!("{:?}", self.states.registry(&rd).unwrap())
            );
        }
    }

    fn problems(&self, credential: &Credential) -> Vec<String> {
        self.report(credential, false).problems
    }
}

#[test]
fn a_registry_states_a_credential_issued_and_revoked_in_the_open() {
    let mut w = World::new();
    let mut issuer = Party::new(1, &mut w.log);
    let other = Party::new(11, &mut w.log);
    let format = Format::v2(Kind::Json);
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();

    // Not anchored: refused. Anchored by the issuer with a seal of number and digest: taken in.
    assert!(w
        .states
        .process(rip.clone(), &w.log)
        .unwrap_err()
        .to_string()
        .contains("does not anchor"));
    assert_eq!(rip.anchor().unwrap(), json!({ "s": "0", "d": rip.said() }));
    issuer.anchor(vec![rip.anchor().unwrap()], &mut w.log);
    w.states.process(rip.clone(), &w.log).unwrap();
    w.states.process(rip.clone(), &w.log).unwrap();
    let rd = rip.said().to_string();
    assert_eq!(w.states.registry(&rd).unwrap().unwrap().issuer, issuer.pre);

    let made = credential_as(&issuer.terms(Some(&rd), None), format).unwrap();
    assert!(w.problems(&made)[0].contains("does not show the credential as issued"));

    // An update out of turn is refused; the next one in turn is taken in.
    let late = registry::update(&rd, 2, rip.said(), DT, made.said(), "issued", format).unwrap();
    issuer.anchor(vec![late.anchor().unwrap()], &mut w.log);
    assert!(w
        .states
        .process(late, &w.log)
        .unwrap_err()
        .to_string()
        .contains("follows the one before"));
    let issued = registry::update(&rd, 1, rip.said(), DT, made.said(), "issued", format).unwrap();
    let at = issuer.anchor(vec![issued.anchor().unwrap()], &mut w.log);
    w.states.process(issued.clone(), &w.log).unwrap();
    let report = w.report(&made, false);
    assert_eq!(report.problems, Vec::<String>::new());
    assert_eq!(report.status, Status::Issued { anchored_at: at });
    assert_eq!(report.state.as_deref(), Some("issued"));

    // Another event at a number already held is refused.
    let fork = registry::update(&rd, 1, rip.said(), DT, made.said(), "revoked", format).unwrap();
    issuer.anchor(vec![fork.anchor().unwrap()], &mut w.log);
    assert!(w
        .states
        .process(fork, &w.log)
        .unwrap_err()
        .to_string()
        .contains("another event"));

    // A state the verifier does not know as issued is reported in the registry's own word.
    let held =
        registry::update(&rd, 2, issued.said(), DT, made.said(), "suspended", format).unwrap();
    issuer.anchor(vec![held.anchor().unwrap()], &mut w.log);
    w.states.process(held.clone(), &w.log).unwrap();
    assert!(w.problems(&made)[0].contains("'suspended'"));

    let revoked =
        registry::update(&rd, 3, held.said(), DT, made.said(), "revoked", format).unwrap();
    let revoked_at = issuer.anchor(vec![revoked.anchor().unwrap()], &mut w.log);
    w.states.process(revoked, &w.log).unwrap();
    let report = w.report(&made, false);
    assert_eq!(
        report.problems,
        vec!["The credential is revoked.".to_string()]
    );
    assert_eq!(
        report.status,
        Status::Revoked {
            issued_at: at,
            revoked_at
        }
    );

    // A registry of another identifier does not issue this issuer's credential.
    let theirs = credential_as(&other.terms(Some(&rd), None), format).unwrap();
    assert!(w
        .problems(&theirs)
        .iter()
        .any(|p| p.contains("another issuer")));
    // A registry that is not held.
    let nowhere = credential_as(&issuer.terms(Some(made.said()), None), format).unwrap();
    assert!(w.problems(&nowhere)[0].contains("is not held"));
    // The registry named inside the attribute section, with none at the top level.
    let mut terms = issuer.terms(None, None);
    terms.data.insert("rd".into(), json!(rd));
    let inside = credential_as(&terms, format).unwrap();
    assert_eq!(inside.registry(), Some(rd.as_str()));
    assert!(!inside.sad.contains_key("rd"));
    w.reopens();
}

#[test]
fn a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt() {
    let mut w = World::new();
    let mut issuer = Party::new(1, &mut w.log);
    let holder = Party::new(21, &mut w.log);
    let format = Format::v2(Kind::Json);
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut w.log);
    w.states.process(rip.clone(), &w.log).unwrap();
    let rd = rip.said().to_string();
    let made = credential_as(&issuer.terms(Some(&rd), Some(&holder.pre)), format).unwrap();
    let states = ["issued", "revoked"];

    // Event 1 is a placeholder: the registry is in use before any credential exists.
    let mut prior = rip.said().to_string();
    let mut publish = |sn: u128, block: &Blinded, issuer: &mut Party, w: &mut World| {
        let bup = registry::blind_update(&rd, sn, &prior, DT, &block.d, format).unwrap();
        assert!(!String::from_utf8(bup.raw.clone())
            .unwrap()
            .contains(made.said()));
        prior = bup.said().to_string();
        let at = issuer.anchor(vec![bup.anchor().unwrap()], &mut w.log);
        w.states.process(bup, &w.log).unwrap();
        at
    };
    let blind = |sn| registry::blind(SALT, sn, Tier::Test).unwrap();
    publish(
        1,
        &Blinded::new(&blind(1), "", "").unwrap(),
        &mut issuer,
        &mut w,
    );
    assert_eq!(
        w.states.state(&rd, made.said()).unwrap(),
        State::Hidden(None)
    );
    assert!(w.problems(&made)[0].contains("blinded event of the registry is not disclosed"));

    // Event 2 issues it, bound to the holder's latest key event.
    let bound = (holder.sn, holder.prior.as_str());
    let issued = Blinded::bound(&blind(2), made.said(), "issued", bound.0, bound.1).unwrap();
    let at = publish(2, &issued, &mut issuer, &mut w);

    // With the salt, every event opens, and the credential is issued. Another salt opens none.
    let opened = |w: &mut World, salt: &[u8]| {
        w.states
            .disclose_with_salt(&rd, salt, Tier::Test, &[made.said()], &states, Some(bound))
            .unwrap()
    };
    assert_eq!(opened(&mut w, b"anothersalt12345"), 0);
    assert_eq!(opened(&mut w, SALT), 2);
    let report = w.report(&made, false);
    assert_eq!(report.problems, Vec::<String>::new());
    assert_eq!(report.status, Status::Issued { anchored_at: at });

    // A later event the verifier cannot open hides the state again: it may be a revocation.
    let revoked = Blinded::bound(&blind(3), made.said(), "revoked", bound.0, bound.1).unwrap();
    let revoked_at = publish(3, &revoked, &mut issuer, &mut w);
    assert!(matches!(
        w.states.state(&rd, made.said()).unwrap(),
        State::Hidden(Some(_))
    ));
    assert!(!w.report(&made, false).ok);
    // Handed the block itself, as an attachment, the verifier reads the revocation.
    let attached = revoked.attachment().unwrap();
    assert!(attached.starts_with("-b"));
    w.states
        .disclose(&rd, Blinded::read(&attached).unwrap().remove(0))
        .unwrap();
    let report = w.report(&made, false);
    assert_eq!(
        report.status,
        Status::Revoked {
            issued_at: at,
            revoked_at
        }
    );

    // A block that no event of the registry published is not taken in.
    let stray = Blinded::new(&blind(9), made.said(), "issued").unwrap();
    assert!(w.states.disclose(&rd, stray).is_err());

    // A registry may mix open and blinded events.
    let open = registry::update(&rd, 4, &prior, DT, made.said(), "issued", format).unwrap();
    issuer.anchor(vec![open.anchor().unwrap()], &mut w.log);
    w.states.process(open, &w.log).unwrap();
    assert_eq!(w.report(&made, false).state.as_deref(), Some("issued"));
    w.reopens();
}

#[test]
fn a_bound_update_names_a_key_event_the_recipient_log_holds() {
    let mut w = World::new();
    let mut issuer = Party::new(1, &mut w.log);
    let holder = Party::new(21, &mut w.log);
    let format = Format::v2(Kind::Json);
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut w.log);
    w.states.process(rip.clone(), &w.log).unwrap();
    let made = credential_as(&issuer.terms(Some(rip.said()), Some(&holder.pre)), format).unwrap();
    // Bound to an event the holder's log does not have at that number.
    let block = Blinded::bound(
        &registry::blind(SALT, 1, Tier::Test).unwrap(),
        made.said(),
        "issued",
        0,
        rip.said(),
    )
    .unwrap();
    let bup = registry::blind_update(rip.said(), 1, rip.said(), DT, &block.d, format).unwrap();
    issuer.anchor(vec![bup.anchor().unwrap()], &mut w.log);
    w.states.process(bup, &w.log).unwrap();
    w.states.disclose(rip.said(), block).unwrap();
    assert!(w.problems(&made)[0].contains("bound to a key event"));
    w.reopens();
}

#[test]
fn a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest() {
    let mut w = World::new();
    let mut issuer = Party::new(1, &mut w.log);
    let terms = issuer.terms(None, None);
    let made = credential_as(&terms, Format::v2(Kind::Json)).unwrap();
    assert!(w.problems(&made)[0].contains("holds no seal of its digest"));
    let at = issuer.anchor(
        vec![Seal::digest(made.said()).unwrap().to_json()],
        &mut w.log,
    );
    let report = w.report(&made, false);
    assert_eq!(report.problems, Vec::<String>::new());
    assert_eq!(report.status, Status::Issued { anchored_at: at });
    // Opaque data under `cargo` is carried as it is.
    let mut carrying = terms.clone();
    carrying.data.insert(
        "cargo".into(),
        json!({ "blob": [1, 2.5, null], "note": "as is" }),
    );
    let carried = credential_as(&carrying, Format::v2(Kind::Json)).unwrap();
    assert_eq!(
        Credential::from_bytes(&carried.raw)
            .unwrap()
            .attributes()
            .unwrap()["cargo"]["blob"],
        json!([1, 2.5, null])
    );
    // A date without microseconds and a numeric offset, and a recipient that is not an
    // identifier, are refused; so are top-level fields out of their order.
    let mut wrong = terms.clone();
    wrong.dt = "2026-12-06T10:00:00Z".into();
    assert!(credential_as(&wrong, Format::v2(Kind::Json)).is_err());
    let mut wrong = terms.clone();
    wrong.recipient = Some("the holder".into());
    assert!(credential_as(&wrong, Format::v2(Kind::Json))
        .unwrap_err()
        .to_string()
        .contains("not an identifier"));
    // A `u` is a nonce of 128 bits or more, in the credential and in every block.
    let mut wrong = terms.clone();
    wrong.nonce = Some("guessable".into());
    assert!(credential_as(&wrong, Format::v2(Kind::Json))
        .unwrap_err()
        .to_string()
        .contains("128 bits"));
    let mut wrong = terms.clone();
    wrong.rules = Some(json!({ "d": "", "use": { "d": "", "u": "short", "l": "As agreed." } }));
    assert!(credential_as(&wrong, Format::v2(Kind::Json))
        .unwrap_err()
        .to_string()
        .contains("128 bits"));
    let mut shuffled = made.sad.clone();
    let schema = shuffled.shift_remove("s").unwrap();
    shuffled.insert("s".into(), schema);
    assert!(Credential::parse(&openkeri::said::serialize(&shuffled))
        .unwrap_err()
        .to_string()
        .contains("in that order"));
    // Its most compact form has the same digest, so the same seal issues it.
    assert!(w.report(&made.compact().unwrap(), false).ok);
    w.reopens();
}

// ---- forms of one credential ----

#[test]
fn the_specifications_credentials_compact_and_expand_block_by_block() {
    for name in [
        "research",
        "project",
        "transcript_private",
        "transcript_public",
    ] {
        let expanded = spec_credential(&format!("{name}_expanded"));
        let compact = spec_credential(&format!("{name}_compact"));
        assert_eq!(expanded.compact().unwrap(), compact, "{name}");
        assert_eq!(expanded.disclose(&[]).unwrap(), compact, "{name}");
    }
    let full = spec_credential("transcript_private_expanded");
    let compact = spec_credential("transcript_private_compact");

    // Partial disclosure: the rules first, then the attributes without the grades, then the
    // edges without the group inside them. Each form reads on its own and has the one digest.
    let rules = full.disclose(&["r"]).unwrap();
    assert!(rules.sad["r"].is_object() && rules.sad["a"].is_string() && rules.sad["e"].is_string());
    let attributes = full.disclose(&["r", "a"]).unwrap();
    assert_eq!(attributes.sad["a"]["name"], "Zoe Doe");
    assert_eq!(
        attributes.sad["a"]["grades"],
        "EFQnBFeKAeS4DAWYoKDwWXOT4h2-XaGk7-w4-2N4ktXy"
    );
    let edges = full.disclose(&["e", "e.accreditation"]).unwrap();
    assert!(edges.sad["e"]["accreditation"].is_object() && edges.sad["e"]["reports"].is_string());
    // A block is in full only when the block above it is.
    assert!(full.disclose(&["a.grades"]).unwrap().sad["a"].is_string());
    let all = [
        "a",
        "a.grades",
        "e",
        "e.accreditation",
        "e.reports",
        "e.reports.research",
        "e.reports.project",
        "r",
    ];
    assert_eq!(full.disclose(&all).unwrap(), full);
    for form in [&rules, &attributes, &edges] {
        assert_eq!(form.said(), full.said());
        assert_eq!(&Credential::from_bytes(&form.raw).unwrap(), form);
    }

    // Expansion: blocks handed over beside the compact form go in the place of their digests,
    // nested ones too, and the whole is the credential again.
    let blocks = [
        full.sad["a"].clone(),
        full.sad["e"].clone(),
        full.sad["r"].clone(),
    ];
    assert_eq!(compact.expand(&blocks).unwrap(), full);
    let grades = full.sad["a"]["grades"].clone();
    let partly = attributes.expand(std::slice::from_ref(&grades)).unwrap();
    assert_eq!(partly.sad["a"]["grades"]["math"], json!(3.0));
    // A block that was changed, and a block that is not part of the credential, are refused.
    let mut forged = full.sad["a"].clone();
    forged["gpa"] = json!(4.0);
    assert!(compact
        .expand(&[forged])
        .unwrap_err()
        .to_string()
        .contains("most compact form"));
    let stranger = spec_credential("research_expanded").sad["a"].clone();
    assert!(compact
        .expand(&[stranger])
        .unwrap_err()
        .to_string()
        .contains("nowhere"));

    // The specification's own partial disclosure: the rule block against a compact credential.
    let v = vectors();
    let partial = spec_credential("partial_compact");
    let rule: Value = serde_json::from_str(v["rule_block"].as_str().unwrap()).unwrap();
    let shown = partial.expand(&[rule]).unwrap();
    assert_eq!(
        shown.rules().unwrap()[0].legal.as_deref(),
        Some("AS IS basis. MUST NOT be shared.")
    );
    assert_eq!(shown.said(), "EDlaFELjgpoRQ7zPh0DISKR1n5ku1UZWr_my6bLF8Bjg");
}

#[test]
fn a_section_travels_as_a_message_of_its_own() {
    let full = spec_credential("transcript_private_expanded");
    let compact = full.compact().unwrap();
    let mut blocks = Vec::new();
    for (label, ilk) in [("a", "att"), ("e", "edg"), ("r", "rul")] {
        let message = full.section(label).unwrap();
        assert_eq!(message.sad["t"], ilk);
        assert_eq!(
            message.sad.keys().collect::<Vec<_>>(),
            ["v", "t", "d", label]
        );
        let read = Section::from_bytes(&message.raw).unwrap();
        assert_eq!(read, message);
        // The section's digest is what the compact credential holds; the message's is its own.
        assert_eq!(
            read.section_said().unwrap(),
            compact.sad[label].as_str().unwrap()
        );
        assert_ne!(read.said(), read.section_said().unwrap());
        blocks.push(read.value().clone());
    }
    assert_eq!(compact.expand(&blocks).unwrap(), full);
    // A compact credential has no section to send, and a changed section is refused.
    assert!(compact.section("a").is_err());
    let forged = full
        .section("a")
        .unwrap()
        .text()
        .unwrap()
        .replace("Zoe", "Zed");
    assert!(Section::parse(&forged).is_err());

    // The schema travels the same way, and in the CESR-native form a message has fixed fields.
    let mut with_schema = full.sad.clone();
    with_schema["s"] = Value::Object(spec_schema(full.schema()));
    let text =
        String::from_utf8(openkeri::said::serialize_as(Kind::Json, &with_schema).unwrap()).unwrap();
    let text = text.replace(
        "ACDCCAACAAJSONAAXG.",
        &format!("ACDCCAACAAJSON{}.", b64(text.len())),
    );
    let inline = Credential::parse(&text).unwrap();
    assert_eq!(inline.said(), full.said());
    let sch = inline.section("s").unwrap();
    assert_eq!(sch.sad["t"], "sch");
    assert_eq!(
        Section::from_bytes(&sch.raw)
            .unwrap()
            .section_said()
            .unwrap(),
        full.schema()
    );

    let mut terms = Terms {
        issuer: full.issuer().into(),
        schema: full.schema().into(),
        nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
        dt: DT.into(),
        ..Terms::default()
    };
    terms.data.insert("name".into(), json!("Zoe Doe"));
    let native = credential_as(&terms, Format::v2(Kind::Cesr)).unwrap();
    let att = native.section("a").unwrap();
    assert!(
        att.text().unwrap().starts_with("-F") && att.text().unwrap().contains("Xatt"),
        "{}",
        att.text().unwrap()
    );
    assert_eq!(Section::from_bytes(&att.raw).unwrap(), att);
    assert_eq!(
        att.section_said().unwrap(),
        native.compact().unwrap().sad["a"].as_str().unwrap()
    );
}

/// A size as the four Base64 characters of a version string.
fn b64(n: usize) -> String {
    openkeri::cesr::int_to_b64(n as u64, 4).unwrap()
}

#[test]
fn a_metadata_credential_commits_without_the_digest_of_the_real_one() {
    let full = spec_credential("transcript_private_expanded");
    assert!(full.is_private() && full.has_private_attributes() && !full.is_metadata());
    let meta = full.metadata(true).unwrap();
    assert!(meta.is_metadata() && !meta.is_private());
    assert_eq!(meta.sad["u"], "");
    assert!(!meta.sad.contains_key("a"));
    assert_ne!(meta.said(), full.said());
    // It still commits to the issuer, the schema, the edges and the rules.
    for label in ["i", "s", "e", "r", "rd"] {
        assert_eq!(meta.sad[label], full.sad[label]);
    }
    assert_eq!(Credential::from_bytes(&meta.raw).unwrap(), meta);
    // The registry can be held back too, until the terms are agreed.
    assert!(!full.metadata(false).unwrap().sad.contains_key("rd"));
    // With fixed fields the sections that say nothing are empty, natively as well.
    let fixed = full.fixed().unwrap().metadata(false).unwrap();
    assert_eq!(
        (&fixed.sad["u"], &fixed.sad["a"], &fixed.sad["rd"]),
        (&json!(""), &json!(""), &json!(""))
    );
    assert_eq!(Credential::from_bytes(&fixed.raw).unwrap(), fixed);
}

// ---- the aggregate section ----

#[test]
fn the_aggregate_identifier_matches_the_specification() {
    let v = vectors();
    for (kind, name) in [(Kind::Json, "json"), (Kind::Cesr, "cesr")] {
        let list: Vec<Value> =
            serde_json::from_str(v[format!("aggregate_{name}")].as_str().unwrap()).unwrap();
        let saids: Vec<String> = list[1..]
            .iter()
            .map(|b| b["d"].as_str().unwrap().to_string())
            .collect();
        let id = list[0].as_str().unwrap();
        assert_eq!(openkeri::acdc::aggregate_id(kind, &saids, "E").unwrap(), id);
        // The bytes the identifier is the digest of.
        let mut dummied = vec![json!("#".repeat(44))];
        dummied.extend(saids.iter().map(|s| json!(s)));
        let raw = openkeri::said::serialize_value(kind, &Value::Array(dummied)).unwrap();
        assert_eq!(
            String::from_utf8(raw).unwrap(),
            v[format!("aggregate_{name}_raw")].as_str().unwrap()
        );

        // A credential built from the same blocks holds the same identifier and block digests.
        let blocks: Vec<Value> = list[1..].to_vec();
        let terms = Terms {
            issuer: "ECmiMVHTfZIjhA_rovnfx73T3G_FJzIQtzDn1meBVLAz".into(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
            aggregate: Some(blocks),
            ..Terms::default()
        };
        let made = credential_as(&terms, Format::v2(kind)).unwrap();
        assert_eq!(made.sad["A"], Value::Array(list.clone()), "{name}");
        assert_eq!(made.aggregate_id(), Some(id));
        assert_eq!(
            made.recipient(),
            Some("ECWJZFBtllh99fESUOrBvT3EtBujWtDKCmyzDAXWhYmf")
        );
        assert_eq!(Credential::from_bytes(&made.raw).unwrap(), made);

        // Most compact: the identifier alone. Selective disclosure: the list with the chosen
        // blocks in full and the others as digests, as the specification's disclosure shows.
        let compact = made.compact().unwrap();
        assert_eq!(compact.sad["A"], id);
        let disclosed: Value =
            serde_json::from_str(v[format!("aggregate_{name}_disclosed")].as_str().unwrap())
                .unwrap();
        let shown: Vec<&str> = if kind == Kind::Json {
            vec!["A", "A.1"]
        } else {
            vec!["A", "A.1", "A.2"]
        };
        let selective = made.disclose(&shown).unwrap();
        assert_eq!(selective.sad["A"], disclosed, "{name}");
        assert_eq!(selective.said(), made.said());
        assert_eq!(Credential::from_bytes(&selective.raw).unwrap(), selective);
        assert_eq!(
            made.disclose(&["A"])
                .unwrap()
                .aggregate()
                .unwrap()
                .iter()
                .filter(|b| b.is_string())
                .count(),
            3
        );

        // The verifier's side: the compact credential and the list handed over beside it. A
        // block that was changed, or a list with a digest swapped, does not give the identifier.
        assert_eq!(
            compact.expand(std::slice::from_ref(&disclosed)).unwrap(),
            selective
        );
        let mut forged = disclosed.clone();
        forged[1]["i"] = json!("ECsGDKWAYtHBCkiDrzajkxs3Iw2g-dls3bLUsRP4yVdT");
        assert!(compact.expand(&[forged]).is_err());
        let mut swapped = disclosed.clone();
        swapped[3] = json!(id);
        assert!(compact
            .expand(&[swapped])
            .unwrap_err()
            .to_string()
            .contains("identifier"));

        // A schema for the section: the identifier, or a list of it and of blocks or digests.
        if kind == Kind::Json {
            let composed = schema::saidify(
                json!({
                    "$id": "",
                    "$schema": schema::DIALECT,
                    "type": "object",
                    "properties": { "A": { "oneOf": [
                        { "type": "string" },
                        { "type": "array", "items": { "anyOf": [
                            { "type": "string" },
                            { "type": "object", "required": ["d", "u", "i"] },
                            { "type": "object", "required": ["d", "u", "score"], "properties": { "score": { "type": "integer" } } },
                            { "type": "object", "required": ["d", "u", "name"] },
                        ] } },
                    ] } },
                })
                .as_object()
                .unwrap(),
            )
            .unwrap();
            let none = |_: &str| None;
            for form in [&made, &compact, &selective] {
                let instance = Value::Object(form.sad.clone());
                assert!(schema::validate_value(&composed, &instance, &none)
                    .unwrap()
                    .is_empty());
            }
            let mut wrong = made.sad.clone();
            wrong["A"][2]["score"] = json!("high");
            assert!(
                !schema::validate_value(&composed, &Value::Object(wrong), &none)
                    .unwrap()
                    .is_empty()
            );
        }

        // With fixed fields it is an `acg` message; as a section message it is `agg`.
        let fixed = made.fixed().unwrap();
        assert_eq!(fixed.sad["t"], "acg");
        assert_eq!(Credential::from_bytes(&fixed.raw).unwrap(), fixed);
        let agg = made.section("A").unwrap();
        assert_eq!(agg.sad["t"], "agg");
        assert_eq!(
            Section::from_bytes(&agg.raw)
                .unwrap()
                .section_said()
                .unwrap(),
            id
        );
    }

    // An attribute section and an aggregate section do not go together.
    let mut both = spec_credential("research_expanded").sad;
    both.insert(
        "A".into(),
        json!("EN5d44fTNM0M4kmMMVrsH0HwMLRLyb6SoJEV0ogkLdXx"),
    );
    let text = openkeri::said::serialize(&both);
    assert!(Credential::parse(&text).is_err());
}

// ---- schemas ----

#[test]
fn a_credential_validates_against_its_schema_in_every_form() {
    let none = |_: &str| None;
    for name in [
        "research",
        "project",
        "transcript_private",
        "transcript_public",
    ] {
        let full = spec_credential(&format!("{name}_expanded"));
        let compact = spec_credential(&format!("{name}_compact"));
        let schema = spec_schema(full.schema());
        schema::check(&schema).unwrap();
        assert_eq!(schema::said(&schema).unwrap(), full.schema());
        assert_eq!(schema::saidify(&schema).unwrap(), schema);
        assert_eq!(
            schema::validate(&schema, &full, &none).unwrap(),
            Vec::<String>::new(),
            "{name}"
        );
        assert_eq!(
            schema::validate(&schema, &compact, &none).unwrap(),
            Vec::<String>::new(),
            "{name}"
        );
        // After full disclosure the compact variant is not offered.
        // The specification's public transcript still gives its rules by digest, so it is not
        // a full disclosure.
        assert_eq!(
            schema::validate_full(&schema, &full, &none)
                .unwrap()
                .is_empty(),
            name != "transcript_public",
            "{name}"
        );
        assert!(
            !schema::validate_full(&schema, &compact, &none)
                .unwrap()
                .is_empty(),
            "{name}"
        );
    }
    let full = spec_credential("research_expanded");
    let schema = spec_schema(full.schema());

    // A credential of another type, and a schema that is not the one the credential names.
    let transcript = spec_credential("transcript_private_expanded");
    assert!(schema::validate(&schema, &transcript, &none)
        .unwrap_err()
        .to_string()
        .contains("names the schema"));
    let other = Value::Object(transcript.sad.clone());
    assert!(!schema::validate_value(&schema, &other, &none)
        .unwrap()
        .is_empty());

    // A schema is held to its digest, its dialect, its version text and fixed references.
    let changed = |change: &dyn Fn(&mut serde_json::Map<String, Value>), resaid: bool| {
        let mut s = schema.clone();
        change(&mut s);
        let s = if resaid {
            schema::saidify(&s).unwrap()
        } else {
            s
        };
        schema::check(&s).unwrap_err().to_string()
    };
    assert!(changed(&|s| s["title"] = json!("Another"), false).contains("not the digest"));
    assert!(changed(
        &|s| s["$schema"] = json!("http://json-schema.org/draft-04/schema#"),
        true
    )
    .contains("dialect"));
    assert!(changed(&|s| s["version"] = json!("2.0"), true).contains("major.minor.patch"));
    assert!(changed(
        &|s| s["properties"]["x"] = json!({ "$dynamicRef": "#meta" }),
        true
    )
    .contains("fixed"));
    assert!(changed(
        &|s| s["properties"]["x"] = json!({ "$ref": "https://example.com/schema.json" }),
        true
    )
    .contains("names no digest"));
    assert!(changed(
        &|s| s["properties"]["x"] =
            json!({ "$id": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q", "type": "string" }),
        true
    )
    .contains("inside this one"));

    // A new digest has a higher version; a breaking change has a higher major number.
    let mut next = schema.clone();
    next["version"] = json!("2.1.0");
    let next = schema::saidify(&next).unwrap();
    schema::follows(&schema, &next, false).unwrap();
    assert!(schema::follows(&schema, &next, true).is_err());
    assert!(schema::follows(&next, &schema, false).is_err());

    // A reference to another schema names it by digest, in any of three forms, and is answered
    // from what the caller holds; nothing is fetched.
    let part = schema::saidify(
        json!({ "$id": "", "$schema": schema::DIALECT, "type": "string", "maxLength": 3 })
            .as_object()
            .unwrap(),
    )
    .unwrap();
    let part_id = part["$id"].as_str().unwrap().to_string();
    let part = Value::Object(part);
    for reference in [
        part_id.clone(),
        format!("sad:{part_id}"),
        format!("https://example.com/oobi/{part_id}"),
    ] {
        let whole = schema::saidify(
            json!({ "$id": "", "type": "object", "properties": { "code": { "$ref": reference } } })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            schema::references(&Value::Object(whole.clone())).unwrap(),
            vec![part_id.clone()]
        );
        let held = |said: &str| (said == part_id).then(|| part.clone());
        assert!(
            schema::validate_value(&whole, &json!({ "code": "abc" }), &held)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            schema::validate_value(&whole, &json!({ "code": "abcd" }), &held)
                .unwrap()
                .len(),
            1
        );
        assert!(
            schema::validate_value(&whole, &json!({ "code": "abc" }), &none)
                .unwrap_err()
                .to_string()
                .contains("is not held")
        );
    }
}

// ---- edges and rules ----

#[test]
fn the_edge_section_is_a_tree_of_groups_and_edges() {
    let full = spec_credential("transcript_private_expanded");
    let section = full.edge_group().unwrap().unwrap();
    assert_eq!(section.operator, "AND");
    assert_eq!(
        section.said.as_deref(),
        Some("EKlVDgiwF_LvLcc2OojJNkT4i1k8GgO1ILQk2raIoUzr")
    );
    let EdgeNode::Edge(accreditation) = &section.members[0] else {
        panic!()
    };
    assert_eq!(
        accreditation.said,
        "EPXbQWnLaNJ5oSu5JAoZXU5a1c5sicbNWgepjls1flG4"
    );
    assert_eq!(
        accreditation.schema.as_deref(),
        Some("EOlgQaGgXI6Zqikg4I0KWaQeL9sRUGu7PUj78GekKnSf")
    );
    assert_eq!(
        accreditation.block.as_deref(),
        Some("EAdyOKjFvjDtZoh5CpuR2bQ9MZnLnjOENo4j4o4PVX-f")
    );
    let EdgeNode::Group(reports) = &section.members[1] else {
        panic!()
    };
    assert_eq!(
        (reports.name.as_str(), reports.operator.as_str()),
        ("reports", "OR")
    );
    assert_eq!(
        full.edges()
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        ["accreditation", "research", "project"]
    );
    assert_eq!(full.edges()[1].operators, ["NI2I"]);

    // The public form writes each edge as the far digest alone.
    let public = spec_credential("transcript_public_expanded");
    let section = public.edge_group().unwrap().unwrap();
    assert!(
        matches!(&section.members[0], EdgeNode::Compact { name, .. } if name == "accreditation")
    );
    assert_eq!(public.edges().len(), 3);
    // A compact edge section cannot be followed, and a verifier says so.
    let compact = full.compact().unwrap();
    assert!(compact.edge_group().unwrap().is_none());
    assert!(compact.unread_edges()[0].contains("digest alone"));

    // What a section must not hold. Each is refused when the credential is made and when read.
    let far = "EPXbQWnLaNJ5oSu5JAoZXU5a1c5sicbNWgepjls1flG4";
    let refused = |edges: Value| {
        let terms = Terms {
            issuer: full.issuer().into(),
            schema: full.schema().into(),
            dt: DT.into(),
            edges: Some(edges),
            ..Terms::default()
        };
        credential_as(&terms, Format::v2(Kind::Json))
            .unwrap_err()
            .to_string()
    };
    assert!(refused(json!({ "d": "", "w": 1, "x": { "n": far } })).contains("has no weight"));
    assert!(refused(json!({ "d": "", "o": "XOR", "x": { "n": far } })).contains("one of AND"));
    assert!(
        refused(json!({ "d": "", "x": { "n": far, "o": "AND" } })).contains("an edge's operators")
    );
    assert!(refused(json!({ "d": "", "x": { "o": "NOT", "n": far } })).contains("in that order"));
    assert!(refused(json!({ "d": "", "x": { "n": far }, "o": "OR" })).contains("in that order"));
    assert!(
        refused(json!({ "u": "0ABhY2Rjc3BlY3dvcmtyYXcw", "d": "", "x": { "n": far } }))
            .contains("other than first")
    );
    assert!(refused(json!({ "d": "", "l": { "n": far } })).contains("reserved label"));
    assert!(refused(json!({ "d": "", "x": 7 })).contains("not an edge"));

    // Weights and the two averages, over values the caller reads from the far credentials.
    let terms = Terms {
        issuer: full.issuer().into(),
        schema: full.schema().into(),
        dt: DT.into(),
        edges: Some(
            json!({ "d": "", "o": "WAVG", "a": { "n": far, "w": 3 }, "b": { "o": "AVG", "w": 1, "c": { "n": far }, "e": { "n": far } } }),
        ),
        ..Terms::default()
    };
    let section = credential_as(&terms, Format::v2(Kind::Json))
        .unwrap()
        .edge_group()
        .unwrap()
        .unwrap();
    assert_eq!(section.average(&[4.0, 2.0]).unwrap(), 3.5);
    let EdgeNode::Group(inner) = &section.members[1] else {
        panic!()
    };
    assert_eq!(inner.average(&[1.0, 2.0]).unwrap(), 1.5);
    assert!(section.average(&[4.0]).is_err());
}

#[test]
fn edge_groups_and_operators_decide_whether_a_chain_holds() {
    let mut w = World::new();
    let mut a = Party::new(1, &mut w.log);
    let mut b = Party::new(21, &mut w.log);
    // Two credentials that verify, issued to nobody, and one that was never issued.
    let mut terms = a.terms(None, None);
    let good = a.issue(&terms, &mut w.log);
    terms
        .data
        .insert("name".into(), json!("Moonshadow College"));
    let fine = a.issue(&terms, &mut w.log);
    terms.data.insert("name".into(), json!("Nowhere College"));
    let bad = credential_as(&terms, Format::v2(Kind::Json)).unwrap();
    w.held = vec![good.clone(), fine.clone(), bad.clone()];

    let mut near = |edges: Value, w: &mut World| {
        let mut terms = b.terms(None, None);
        terms.edges = Some(edges);
        let made = b.issue(&terms, &mut w.log);
        w.report(&made, false)
    };
    let (g, f, x) = (good.said(), fine.said(), bad.said());
    let holds = |report: &Report| assert_eq!(report.problems, Vec::<String>::new());

    // AND, stated or not: every member.
    holds(&near(
        json!({ "d": "", "one": { "n": g }, "two": { "n": f } }),
        &mut w,
    ));
    let report = near(
        json!({ "d": "", "o": "AND", "one": { "n": g }, "two": { "n": x } }),
        &mut w,
    );
    assert!(report
        .problems
        .iter()
        .any(|p| p.contains("edge 'two' names does not verify")));

    // OR: one is enough, and the member that fails is a note, not a problem.
    let report = near(
        json!({ "d": "", "o": "OR", "one": { "n": g }, "two": { "n": x } }),
        &mut w,
    );
    holds(&report);
    assert!(report.notes.iter().any(|n| n.contains("edge 'two'")));
    assert_eq!(report.edges.len(), 2);
    let report = near(
        json!({ "d": "", "o": "OR", "one": { "n": x }, "two": { "n": x } }),
        &mut w,
    );
    assert!(report.problems[0].contains("states OR"));

    // NAND: not all. NOR: none.
    holds(&near(
        json!({ "d": "", "o": "NAND", "one": { "n": g }, "two": { "n": x } }),
        &mut w,
    ));
    assert!(near(
        json!({ "d": "", "o": "NAND", "one": { "n": g }, "two": { "n": f } }),
        &mut w
    )
    .problems[0]
        .contains("states NAND"));
    holds(&near(
        json!({ "d": "", "o": "NOR", "one": { "n": x } }),
        &mut w,
    ));
    assert!(near(
        json!({ "d": "", "o": "NOR", "one": { "n": g }, "two": { "n": x } }),
        &mut w
    )
    .problems[0]
        .contains("states NOR"));

    // NOT inverts one edge; groups nest, each with its own operator.
    holds(&near(
        json!({ "d": "", "one": { "n": x, "o": "NOT" } }),
        &mut w,
    ));
    assert!(near(
        json!({ "d": "", "one": { "n": g, "o": ["NI2I", "NOT"] } }),
        &mut w
    )
    .problems[0]
        .contains("states NOT"));
    holds(&near(
        json!({ "d": "", "one": { "n": g }, "either": { "o": "OR", "two": { "n": x }, "three": { "n": f } } }),
        &mut w,
    ));
    assert!(!near(json!({ "d": "", "one": { "n": g }, "either": { "o": "OR", "two": { "n": x }, "three": { "n": x } } }), &mut w).ok);
    // The averaging operators ask of validity what AND asks.
    assert!(
        !near(
            json!({ "d": "", "o": "AVG", "one": { "n": g }, "two": { "n": x } }),
            &mut w
        )
        .ok
    );

    // Of the issuer rules stated on one edge, the last applies.
    assert!(
        !near(
            json!({ "d": "", "one": { "n": g, "o": ["NI2I", "I2I"] } }),
            &mut w
        )
        .ok
    );
    holds(&near(
        json!({ "d": "", "one": { "n": g, "o": ["I2I", "NI2I"] } }),
        &mut w,
    ));

    // A member written as one digest is an edge to a held credential, or is reported.
    holds(&near(json!({ "d": "", "one": g }), &mut w));
    assert!(
        near(json!({ "d": "", "one": good.schema() }), &mut w).problems[0].contains("one digest")
    );

    // DI2I: the issuer is the far credential's recipient, or an identifier it delegated.
    let mut terms = a.terms(None, Some(&b.pre));
    terms.data.insert("name".into(), json!("Issued to b"));
    let to_b = a.issue(&terms, &mut w.log);
    w.held.push(to_b.clone());
    let dip = incept(&Inception {
        delegator: Some(b.pre.clone()),
        ..Inception::single(
            &signer(41).public_key(),
            &key_digest(&signer(42).public_key()),
        )
    })
    .unwrap();
    b.anchor(
        vec![openkeri::event::seal(dip.pre(), 0, dip.said())],
        &mut w.log,
    );
    let mut delegate = Party {
        key: 41,
        pre: dip.pre().into(),
        sn: 0,
        prior: dip.said().into(),
    };
    delegate.accept(dip, &mut w.log);
    let mut by_delegate = |operator: &str, w: &mut World| {
        let mut terms = delegate.terms(None, None);
        terms.edges = Some(json!({ "d": "", "one": { "n": to_b.said(), "o": operator } }));
        let made = delegate.issue(&terms, &mut w.log);
        w.report(&made, false)
    };
    holds(&by_delegate("DI2I", &mut w));
    assert!(by_delegate("I2I", &mut w).problems[0].contains("issued to another identifier"));
    w.reopens();
}

#[test]
fn a_chain_that_leads_back_to_itself_is_reported() {
    // A cycle cannot be made honestly, since a digest cannot name a credential made after it.
    // A caller that answers an edge with a credential whose own edge names the first one back
    // is what a verifier can meet.
    let mut w = World::new();
    let mut a = Party::new(1, &mut w.log);
    let first = a.issue(&a.terms(None, None), &mut w.log);
    let mut terms = a.terms(None, None);
    terms.edges = Some(json!({ "d": "", "back": { "n": first.said() } }));
    let second = a.issue(&terms, &mut w.log);
    // `first` with an edge to `second` cannot have `first`'s digest; the verifier is instead
    // asked to check `second`, whose chain passes `second` again through a forged answer.
    let credentials = |said: &str| (said == first.said()).then(|| second.clone());
    let states = registry::Registries::new();
    let report = verify::credential_with(
        &second,
        &Held {
            log: &w.log,
            registries: &w.v1,
            states: &states,
            credentials: &credentials,
            schemas: None,
        },
    );
    assert!(report.problems[0].contains("is not the one the edge names"));

    // A real loop in what the caller holds: two version 1 style answers cannot exist, so the
    // trail is tested on its own terms, with an edge that names the credential it sits in.
    let mut looped = second.sad.clone();
    looped["e"]["back"]["n"] = json!(second.said());
    let looped = Credential {
        sad: looped,
        raw: Vec::new(),
    };
    let credentials = |_: &str| Some(looped.clone());
    let report = verify::credential_with(
        &looped,
        &Held {
            log: &w.log,
            registries: &w.v1,
            states: &states,
            credentials: &credentials,
            schemas: None,
        },
    );
    assert!(
        report.problems.iter().any(|p| p.contains("no cycle")),
        "{:?}",
        report.problems
    );
    w.reopens();
}

#[test]
fn rules_are_a_tree_of_clauses() {
    let full = spec_credential("transcript_private_expanded");
    let rules = full.rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].path, "");
    assert!(rules[0]
        .legal
        .as_deref()
        .unwrap()
        .starts_with("Issuer provides this ACDC"));

    let made = |rules: Value| {
        let terms = Terms {
            issuer: full.issuer().into(),
            schema: full.schema().into(),
            dt: DT.into(),
            rules: Some(rules),
            ..Terms::default()
        };
        credential_as(&terms, Format::v2(Kind::Json))
    };
    let nested = made(json!({
        "d": "",
        "disclaimers": {
            "d": "",
            "l": "The person or legal entity identified by this ACDC is the Issuee.",
            "warranty": { "d": "", "u": "0ABhY2Rjc3BlY3dvcmtyYXcw", "l": "Issuer provides this ACDC on an AS IS basis." },
            "liability": "The Issuer SHALL NOT be liable.",
        },
        "permitted": { "l": "The Issuee MAY share this ACDC." },
    }))
    .unwrap();
    let rules = nested.rules().unwrap();
    assert_eq!(
        rules.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        [
            "disclaimers",
            "disclaimers.warranty",
            "disclaimers.liability",
            "permitted"
        ]
    );
    assert!(rules[1].said.is_some() && rules[2].said.is_none());
    // A clause with a digest can be given by it, and shown later against it.
    let hidden = nested.disclose(&["r", "r.disclaimers"]).unwrap();
    let rules = hidden.rules().unwrap();
    assert_eq!(
        (rules[1].legal.as_deref(), rules[1].said.is_some()),
        (None, true)
    );
    let warranty = nested.sad["r"]["disclaimers"]["warranty"].clone();
    assert_eq!(
        hidden.expand(&[warranty]).unwrap(),
        nested
            .disclose(&["r", "r.disclaimers", "r.disclaimers.warranty"])
            .unwrap()
    );

    let refused = |rules: Value| made(rules).unwrap_err().to_string();
    assert!(
        refused(json!({ "d": "", "x": { "l": "Text.", "d": "" } })).contains("other than first")
    );
    assert!(
        refused(json!({ "l": "Text.", "u": "0ABhY2Rjc3BlY3dvcmtyYXcw" }))
            .contains("other than right after")
    );
    assert!(refused(json!({ "d": "", "x": {} })).contains("no legal text"));
    assert!(refused(json!({ "d": "", "x": { "l": 5 } })).contains("is not text"));
    assert!(refused(json!({ "d": "", "n": { "l": "Text." } })).contains("reserved label"));
}

// ---- a whole chain, with schemas ----

#[test]
fn a_chain_verifies_with_registries_schemas_and_groups_together() {
    let mut w = World::new();
    let mut college = Party::new(1, &mut w.log);
    let mut board = Party::new(21, &mut w.log);
    let format = Format::v2(Kind::Json);
    let section = |name: &str| json!({ "description": name, "oneOf": [{ "type": "string" }, { "type": "object" }] });
    let schema_of = |attributes: Value| {
        Value::Object(
            schema::saidify(
                json!({
                    "$id": "",
                    "$schema": schema::DIALECT,
                    "version": "1.0.0",
                    "type": "object",
                    "required": ["v", "d", "i", "s", "a"],
                    "properties": {
                        "a": { "oneOf": [{ "type": "string" }, attributes] },
                        "e": section("edges"),
                        "r": section("rules"),
                    },
                })
                .as_object()
                .unwrap(),
            )
            .unwrap(),
        )
    };
    let accreditation = schema_of(
        json!({ "type": "object", "required": ["level"], "properties": { "level": { "enum": ["gold", "silver"] } } }),
    );
    let transcript = schema_of(
        json!({ "type": "object", "required": ["gpa"], "properties": { "gpa": { "type": "number", "maximum": 4 } } }),
    );
    w.schemas = vec![accreditation.clone(), transcript.clone()];
    let id = |s: &Value| s["$id"].as_str().unwrap().to_string();

    // The board accredits the college, through a registry with open updates.
    let rip = registry::incept(&board.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    board.anchor(vec![rip.anchor().unwrap()], &mut w.log);
    w.states.process(rip.clone(), &w.log).unwrap();
    let mut terms = board.terms(Some(rip.said()), Some(&college.pre));
    terms.schema = id(&accreditation);
    terms.data = json!({ "level": "gold" }).as_object().unwrap().clone();
    let accredited = credential_as(&terms, format).unwrap();
    let upd = registry::update(
        rip.said(),
        1,
        rip.said(),
        DT,
        accredited.said(),
        "issued",
        format,
    )
    .unwrap();
    board.anchor(vec![upd.anchor().unwrap()], &mut w.log);
    w.states.process(upd.clone(), &w.log).unwrap();
    assert_eq!(w.report(&accredited, true).problems, Vec::<String>::new());

    // The college issues a transcript with no registry, chained to its accreditation.
    let mut terms = college.terms(None, None);
    terms.schema = id(&transcript);
    terms.data = json!({ "gpa": 3.5 }).as_object().unwrap().clone();
    terms.edges = Some(
        json!({ "d": "", "accreditation": { "n": accredited.said(), "s": id(&accreditation) } }),
    );
    let issued = college.issue(&terms, &mut w.log);
    w.held = vec![accredited.clone()];
    let report = w.report(&issued, true);
    assert_eq!(report.problems, Vec::<String>::new());
    assert!(report.edges[0].1.as_ref().unwrap().ok);

    // Attributes the schema does not allow; a schema that is not held; an edge that holds the
    // far credential to a schema it does not satisfy.
    terms.data = json!({ "gpa": 4.5 }).as_object().unwrap().clone();
    let inflated = college.issue(&terms, &mut w.log);
    assert!(w.report(&inflated, true).problems[0].contains("does not validate"));
    assert!(w.report(&inflated, false).ok);
    terms.data = json!({ "gpa": 3.5 }).as_object().unwrap().clone();
    terms.edges =
        Some(json!({ "d": "", "accreditation": { "n": accredited.said(), "s": id(&transcript) } }));
    let mismatched = college.issue(&terms, &mut w.log);
    assert!(
        w.report(&mismatched, true).problems[0].contains("does not validate against the schema")
    );
    w.schemas.pop();
    assert!(w.report(&issued, true).problems[0].contains("is not held"));
    w.schemas.push(transcript);

    // Revoking the accreditation breaks the chain above it.
    let rev = registry::update(
        rip.said(),
        2,
        upd.said(),
        DT,
        accredited.said(),
        "revoked",
        format,
    )
    .unwrap();
    board.anchor(vec![rev.anchor().unwrap()], &mut w.log);
    w.states.process(rev, &w.log).unwrap();
    assert!(w.report(&issued, true).problems[0].contains("does not verify"));
    w.reopens();
}

// ---- bulk issuance ----

#[test]
fn a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies() {
    let mut w = World::new();
    let mut issuer = Party::new(1, &mut w.log);
    let holder = Party::new(21, &mut w.log);
    let format = Format::v2(Kind::Json);
    let mut template = issuer.terms(None, Some(&holder.pre));
    template.data.insert(
        "address".into(),
        json!({ "d": "", "u": "", "city": "Penzance" }),
    );
    let set = bulk::issue(&template, 12, SALT, Tier::Test, format).unwrap();

    // Every nonce comes from the salt at its path; the copies differ in every digest.
    let nonce = |path: &str| salt::nonce(SALT, path, Tier::Test).unwrap();
    let tenth = &set.credentials[10];
    assert_eq!(tenth.sad["u"], json!(nonce("a")));
    assert_eq!(tenth.sad["a"]["u"], json!(nonce("a/0")));
    assert_eq!(tenth.sad["a"]["address"]["u"], json!(nonce("a/0/0")));
    assert_eq!(set.factors[10], nonce("a."));
    assert_eq!(set.factors[11], bulk::factor(SALT, 11, Tier::Test).unwrap());
    let mut saids: Vec<&str> = set.credentials.iter().map(Credential::said).collect();
    saids.dedup();
    assert_eq!(saids.len(), 12);
    // The holder makes any copy again from the template, the salt and its number.
    let again = credential_as(
        &bulk::copy(&template, 10, SALT, Tier::Test).unwrap(),
        format,
    )
    .unwrap();
    assert_eq!(&again, tenth);

    // The aggregate: digests over CESR text.
    assert_eq!(
        set.blinded[3],
        openkeri::cesr::digest(
            format!("{}{}", set.factors[3], set.credentials[3].said()).as_bytes()
        )
    );
    assert_eq!(
        set.aggregate,
        openkeri::cesr::digest(set.blinded.concat().as_bytes())
    );
    assert_eq!(set.aggregate, bulk::aggregate(&set.blinded));

    // Before the issuer seals the aggregate, nothing shows the set was issued.
    let proof = set.proof(3).unwrap();
    let check = |c: &Credential, p: &bulk::Proof, rd: Option<&str>, w: &World| {
        bulk::verify(c, p, rd, &w.log, &w.states)
    };
    assert!(check(&set.credentials[3], &proof, None, &w)
        .unwrap_err()
        .to_string()
        .contains("no seal of the aggregate"));
    let at = issuer.anchor(vec![set.seal().unwrap().to_json()], &mut w.log);
    assert_eq!(
        check(&set.credentials[3], &proof, None, &w).unwrap(),
        bulk::Anchor::Direct { anchored_at: at }
    );
    // The compact copy proves the same; the list tells nobody which other digests are in it.
    assert!(check(&set.credentials[3].compact().unwrap(), &proof, None, &w).is_ok());
    assert!(!proof
        .blinded
        .iter()
        .any(|b| set.credentials.iter().any(|c| c.said() == b)));
    // Another copy's factor, a credential outside the set, and a shortened list all fail.
    assert!(check(&set.credentials[4], &proof, None, &w).is_err());
    let outside = credential_as(&issuer.terms(None, None), format).unwrap();
    assert!(check(&outside, &proof, None, &w).is_err());
    let mut short = proof.clone();
    short.blinded.pop();
    assert!(check(&set.credentials[3], &short, None, &w).is_err());

    // Through a registry: a blinded update names the aggregate in `td`, and the holder gives the
    // registry apart from the credential, after the terms are agreed.
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut w.log);
    w.states.process(rip.clone(), &w.log).unwrap();
    let block = Blinded::new(
        &registry::blind(SALT, 1, Tier::Test).unwrap(),
        &set.aggregate,
        "issued",
    )
    .unwrap();
    let bup = registry::blind_update(rip.said(), 1, rip.said(), DT, &block.d, format).unwrap();
    issuer.anchor(vec![bup.anchor().unwrap()], &mut w.log);
    w.states.process(bup, &w.log).unwrap();
    assert!(check(
        &set.credentials[5],
        &set.proof(5).unwrap(),
        Some(rip.said()),
        &w
    )
    .unwrap_err()
    .to_string()
    .contains("not disclosed"));
    w.states
        .disclose_with_salt(
            rip.said(),
            SALT,
            Tier::Test,
            &[&set.aggregate],
            &["issued", "revoked"],
            None,
        )
        .unwrap();
    let bulk::Anchor::Registry(standing) = check(
        &set.credentials[5],
        &set.proof(5).unwrap(),
        Some(rip.said()),
        &w,
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(standing.state, "issued");

    // Each copy to another identifier of the holder, each with a registry of its own.
    let registries = [
        "EOMMCyztOvg970W0dZVJT2JIwlQ22DSeY7wtxNBBtpmX",
        "ECOWJI9kAjpCFYJ7RenpJx2w66-GsGlhyKLO-Or3qOIQ",
    ];
    let own = bulk::issue_each(&template, 2, SALT, Tier::Test, format, &|k, terms| {
        terms.registry = Some(registries[k].to_string());
    })
    .unwrap();
    assert_eq!(own.credentials[1].registry(), Some(registries[1]));

    // A set of selectively disclosable credentials: block `j` of copy `k` at the path `k/j`.
    let mut template = issuer.terms(None, None);
    template.aggregate = Some(vec![
        json!({ "u": "", "i": holder.pre }),
        json!({ "u": "", "score": 96 }),
    ]);
    let set = bulk::issue(&template, 2, SALT, Tier::Test, format).unwrap();
    assert_eq!(
        set.credentials[1].aggregate().unwrap()[1]["u"],
        json!(nonce("1/1"))
    );
    assert_eq!(set.credentials[1].aggregate().unwrap()[1]["score"], 96);
    assert!(bulk::issue(&template, 0, SALT, Tier::Test, format).is_err());
    w.reopens();
}

/// Every published vLEI schema states JSON Schema draft-07. A verifier reads one by the rules of
/// draft-07, whether it is a credential's own schema or one that a schema refers to; an issuer
/// publishes none.
#[test]
fn a_draft_07_schema_is_read_as_draft_07_and_not_published() {
    let made = |schema: Value| schema::saidify(schema.as_object().unwrap()).unwrap();
    // `dependentRequired` is a rule in 2020-12 and nothing in draft-07; an array of `items` is a
    // rule for each place in draft-07.
    let body = |dialect: &str| {
        made(json!({
            "$id": "", "$schema": dialect, "version": "1.0.0", "type": "object",
            "dependentRequired": { "a": ["b"] }
        }))
    };
    let none = |_: &str| None;
    let failures = |schema: &serde_json::Map<String, Value>, value: Value| {
        schema::validate_value(schema, &value, &none).unwrap().len()
    };
    let (old, new) = (body(schema::DRAFT_07), body(schema::DIALECT));
    assert_eq!(failures(&old, json!({ "a": 1 })), 0);
    assert_eq!(failures(&new, json!({ "a": 1 })), 1);
    let places = made(json!({
        "$id": "", "$schema": schema::DRAFT_07, "items": [{ "type": "string" }, { "type": "integer" }]
    }));
    assert_eq!(failures(&places, json!(["one", 2])), 0);
    assert_eq!(failures(&places, json!([1, "two"])), 2);

    // Each schema is read in the dialect it states, a schema referred to among them.
    for (outer, inner, count) in [
        (schema::DIALECT, &old, 0),
        (schema::DIALECT, &new, 1),
        (schema::DRAFT_07, &old, 0),
        (schema::DRAFT_07, &new, 1),
    ] {
        let whole = made(json!({
            "$id": "", "$schema": outer, "properties": { "x": { "$ref": inner["$id"] } }
        }));
        let held = |said: &str| (inner["$id"] == said).then(|| Value::Object(inner.clone()));
        let found = schema::validate_value(&whole, &json!({ "x": { "a": 1 } }), &held).unwrap();
        assert_eq!(found.len(), count, "{outer} refers to {}", inner["$schema"]);
    }

    schema::check(&old).unwrap();
    schema::check_issued(&new).unwrap();
    let refused = schema::check_issued(&old).unwrap_err().to_string();
    assert!(refused.contains("publishes is in the dialect"), "{refused}");
    assert!(schema::issue(&old).is_err());
}
