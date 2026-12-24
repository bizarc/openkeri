//! Whose chain a credential's is. A chain that holds may be anyone's: these tests build chains
//! that hold, from issuers the verifier trusts and from issuers that only point at them, and
//! check that a credential is valid under a policy only where its authority comes from a
//! trusted issuer. They check too that a report says what it did not check.

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::event::{incept, interact, seal, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry;
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::verify::{credential_under, credential_with, Held, Policy, Report};
use serde_json::{json, Value};

const DT: &str = "2026-12-24T10:00:00.000000+00:00";
const NO_ROOT: &str = "No trusted root was checked";
const NOT_TRUSTED: &str = "does not lead back to a trusted issuer";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

struct Party {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
}

struct World {
    log: Log,
    registries: tel::Registries,
    states: registry::Registries,
    held: Vec<Credential>,
}

impl World {
    fn new() -> Self {
        Self {
            log: Log::new(),
            registries: tel::Registries::new(),
            states: registry::Registries::new(),
            held: vec![],
        }
    }

    fn accept(&mut self, key: u8, event: Event) {
        let signature = signer(key).sign_indexed(&event.raw, 0);
        self.log
            .process(Message::new(event, vec![signature]))
            .unwrap();
    }

    fn party(&mut self, key: u8) -> Party {
        self.incept(key, None)
    }

    fn incept(&mut self, key: u8, delegator: Option<&mut Party>) -> Party {
        let icp = incept(&Inception {
            delegator: delegator.as_ref().map(|d| d.pre.clone()),
            ..Inception::single(
                &signer(key).public_key(),
                &key_digest(&signer(key + 1).public_key()),
            )
        })
        .unwrap();
        if let Some(delegator) = delegator {
            self.anchor(delegator, seal(icp.pre(), 0, icp.said()));
        }
        let party = Party {
            key,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        self.accept(key, icp);
        party
    }

    fn anchor(&mut self, by: &mut Party, data: Value) {
        let ixn = interact(&by.pre, by.sn + 1, &by.prior, vec![data]).unwrap();
        by.sn += 1;
        by.prior = ixn.said().into();
        self.accept(by.key, ixn);
    }

    /// A credential from `by` to `to`, sealed in the issuer's log, and held.
    fn issue(&mut self, by: &mut Party, to: Option<&str>, edges: Option<Value>) -> Credential {
        self.issue_in(by, to, edges, None)
    }

    fn issue_in(
        &mut self,
        by: &mut Party,
        to: Option<&str>,
        edges: Option<Value>,
        registry: Option<&str>,
    ) -> Credential {
        let terms = Terms {
            issuer: by.pre.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            registry: registry.map(String::from),
            recipient: to.map(String::from),
            dt: DT.into(),
            data: json!({ "number": self.held.len() })
                .as_object()
                .unwrap()
                .clone(),
            edges,
            ..Terms::default()
        };
        let format = match registry {
            Some(_) => Format::V1,
            None => Format::v2(Kind::Json),
        };
        let made = credential_as(&terms, format).unwrap();
        match registry {
            Some(registry) => {
                let iss = tel::issue(made.said(), registry, DT).unwrap();
                self.anchor(by, seal(iss.pre(), 0, iss.said()));
                self.registries.process(iss, &self.log).unwrap();
            }
            None => self.anchor(by, Seal::digest(made.said()).unwrap().to_json()),
        }
        self.held.push(made.clone());
        made
    }

    fn registry(&mut self, by: &mut Party) -> String {
        let vcp = tel::registry_incept(&by.pre, "0ABhY2Rjc3BlY3dvcmtyYXdh").unwrap();
        self.anchor(by, seal(vcp.pre(), 0, vcp.said()));
        let pre = vcp.pre().to_string();
        self.registries.process(vcp, &self.log).unwrap();
        pre
    }

    fn under(&self, credential: &Credential, policy: &Policy) -> Report {
        let find = |said: &str| self.held.iter().find(|c| c.said() == said).cloned();
        credential_under(
            credential,
            &Held {
                log: &self.log,
                registries: &self.registries,
                states: &self.states,
                credentials: &find,
                schemas: None,
            },
            policy,
        )
    }

    fn trusting(&self, credential: &Credential, trusted: &[&str]) -> Report {
        let trusted: Vec<String> = trusted.iter().map(|t| t.to_string()).collect();
        self.under(
            credential,
            &Policy {
                trusted: Some(&trusted),
                asked: None,
            },
        )
    }
}

fn edge(to: &Credential) -> Value {
    json!({ "n": to.said() })
}

fn with(to: &Credential, operator: &str) -> Value {
    json!({ "n": to.said(), "o": operator })
}

/// The chain itself holds, and the credential does not lead back to `root`.
fn refused(w: &World, credential: &Credential, root: &str) {
    let plain = w.under(credential, &Policy::default());
    assert!(plain.ok, "the chain itself holds: {:?}", plain.problems);
    let report = w.trusting(credential, &[root]);
    assert!(!report.ok);
    assert_eq!(report.trusted, None);
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(
        report.problems[0].contains(NOT_TRUSTED),
        "{:?}",
        report.problems
    );
}

fn trusted(w: &World, credential: &Credential, root: &str) {
    let report = w.trusting(credential, &[root]);
    assert!(report.ok, "{:?}", report.problems);
    assert_eq!(report.trusted.as_deref(), Some(root));
    assert!(!report.unchecked.iter().any(|u| u.contains(NO_ROOT)));
}

#[test]
fn a_look_alike_chain_holds_and_is_not_trusted() {
    let mut w = World::new();
    let chain = |w: &mut World, key: u8| {
        let (mut root, mut issuer, mut entity) = (w.party(key), w.party(key + 2), w.party(key + 4));
        let one = w.issue(&mut root, Some(&issuer.pre), None);
        let edges = json!({ "d": "", "qvi": edge(&one) });
        let two = w.issue(&mut issuer, Some(&entity.pre), Some(edges));
        let edges = json!({ "d": "", "le": with(&two, "I2I") });
        let three = w.issue(&mut entity, None, Some(edges));
        (root.pre, issuer.pre, [one, two, three])
    };
    let (genuine, middle, real) = chain(&mut w, 10);
    let (other, _, copied) = chain(&mut w, 30);
    for credential in &real {
        trusted(&w, credential, &genuine);
        refused(&w, credential, &other);
    }
    for credential in &copied {
        refused(&w, credential, &genuine);
    }
    // An issuer in the middle may be the one trusted, for what it issued and what lies below.
    trusted(&w, &real[2], &middle);
    refused(&w, &real[0], &middle);
    // Of several, any one is enough.
    assert!(w.trusting(&real[2], &[&other, &genuine]).ok);
}

#[test]
fn with_no_trusted_issuer_named_the_report_says_that_none_was_checked() {
    let mut w = World::new();
    let mut root = w.party(10);
    let made = w.issue(&mut root, None, None);
    let find = |_: &str| None;
    let held = Held {
        log: &w.log,
        registries: &w.registries,
        states: &w.states,
        credentials: &find,
        schemas: None,
    };
    for report in [
        credential_with(&made, &held),
        openkeri::verify::credential(&made, &w.log, &w.registries, &find),
    ] {
        assert!(report.ok && report.trusted.is_none());
        assert!(
            report.unchecked[0].contains(NO_ROOT),
            "{:?}",
            report.unchecked
        );
    }
    // An empty list is an answer: no one is trusted.
    let report = w.trusting(&made, &[]);
    assert!(!report.ok && report.problems[0].contains(NOT_TRUSTED));
}

#[test]
fn pointing_at_a_trusted_credential_gives_no_authority() {
    let mut w = World::new();
    let (mut root, mut other) = (w.party(10), w.party(20));
    let holder = w.party(30);
    let genuine = w.issue(&mut root, Some(&holder.pre), None);
    let open = w.issue(&mut root, None, None);
    for edges in [
        json!({ "d": "", "le": with(&genuine, "NI2I") }),
        // With no operator, an edge to a credential with no recipient is `NI2I`.
        json!({ "d": "", "le": edge(&open) }),
        json!({ "d": "", "o": "OR", "le": with(&genuine, "NI2I") }),
        json!({ "d": "", "in": { "o": "AND", "le": with(&genuine, "NI2I") } }),
    ] {
        let made = w.issue(&mut other, None, Some(edges));
        refused(&w, &made, &root.pre);
    }
    // An edge that claims authority does not hold: the issuer is not the recipient, or the
    // credential names none.
    for (claimed, operator) in [
        (&genuine, "I2I"),
        (&genuine, "DI2I"),
        (&open, "I2I"),
        (&open, "DI2I"),
    ] {
        let edges = json!({ "d": "", "le": with(claimed, operator) });
        let made = w.issue(&mut other, None, Some(edges));
        let report = w.trusting(&made, &[&root.pre]);
        assert!(!report.ok && report.trusted.is_none());
    }
}

#[test]
fn an_edge_that_holds_because_a_credential_does_not_gives_no_authority() {
    let mut w = World::new();
    let (mut root, mut holder) = (w.party(10), w.party(20));
    // A credential of the root's that fails, since what it names is not held.
    let gone = json!({ "d": "", "x": { "n": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q" } });
    let fails = w.issue(&mut root, Some(&holder.pre), Some(gone));
    for edges in [
        json!({ "d": "", "le": with(&fails, "NOT") }),
        json!({ "d": "", "o": "NOR", "le": edge(&fails) }),
        json!({ "d": "", "o": "NAND", "le": edge(&fails) }),
    ] {
        let made = w.issue(&mut holder, None, Some(edges));
        refused(&w, &made, &root.pre);
    }
    // In a `NAND` group a member that holds gives none either.
    let good = w.issue(&mut root, Some(&holder.pre), None);
    let edges = json!({ "d": "", "o": "NAND", "a": edge(&good), "b": edge(&fails) });
    let made = w.issue(&mut holder, None, Some(edges));
    refused(&w, &made, &root.pre);
}

#[test]
fn a_chain_does_not_mix_a_trusted_credential_with_one_made_up() {
    let mut w = World::new();
    let (mut root, mut holder, mut friend) = (w.party(10), w.party(20), w.party(30));
    let genuine = w.issue(&mut root, Some(&holder.pre), None);
    let made_up = w.issue(&mut friend, Some(&holder.pre), None);
    for edges in [
        json!({ "d": "", "a": edge(&genuine), "b": edge(&made_up) }),
        json!({ "d": "", "a": edge(&genuine), "b": with(&made_up, "NI2I") }),
        json!({ "d": "", "o": "AVG", "a": edge(&genuine), "b": edge(&made_up) }),
        json!({ "d": "", "a": edge(&genuine), "in": { "o": "OR", "b": edge(&made_up) } }),
        json!({ "d": "", "o": "OR", "b": edge(&made_up) }),
    ] {
        let made = w.issue(&mut holder, None, Some(edges));
        refused(&w, &made, &root.pre);
    }
    // Of an `OR` group one member is enough, so one that is trusted is.
    let edges = json!({ "d": "", "o": "OR", "a": edge(&genuine), "b": edge(&made_up) });
    let made = w.issue(&mut holder, None, Some(edges));
    trusted(&w, &made, &root.pre);
    // One issued to another does not hold, and lends nothing to the made-up one that does.
    let to_friend = w.issue(&mut root, Some(&friend.pre), None);
    let edges = json!({ "d": "", "o": "OR", "a": edge(&to_friend), "b": edge(&made_up) });
    let made = w.issue(&mut holder, None, Some(edges));
    refused(&w, &made, &root.pre);
    // A reference to a credential that is trusted itself stands beside one that gives authority.
    let other = w.issue(&mut root, Some(&friend.pre), None);
    let edges = json!({ "d": "", "a": edge(&genuine), "b": with(&other, "NI2I") });
    let made = w.issue(&mut holder, None, Some(edges));
    trusted(&w, &made, &root.pre);
}

#[test]
fn a_delegator_that_is_trusted_does_not_vouch_for_what_its_delegate_issues() {
    let mut w = World::new();
    let mut root = w.party(10);
    let mut delegate = w.incept(20, Some(&mut root));
    let alone = w.issue(&mut delegate, None, None);
    refused(&w, &alone, &root.pre);
    trusted(&w, &alone, &delegate.pre);
    // A delegate of the recipient has its authority under `DI2I`.
    let mut holder = w.party(30);
    let genuine = w.issue(&mut root, Some(&holder.pre), None);
    let mut below = w.incept(40, Some(&mut holder));
    let edges = json!({ "d": "", "le": with(&genuine, "DI2I") });
    let made = w.issue(&mut below, None, Some(edges));
    trusted(&w, &made, &root.pre);
}

#[test]
fn a_revoked_credential_of_a_trusted_issuer_is_still_refused() {
    let mut w = World::new();
    let (mut root, mut holder) = (w.party(10), w.party(20));
    let rd = w.registry(&mut root);
    let genuine = w.issue_in(&mut root, Some(&holder.pre), None, Some(&rd));
    let edges = json!({ "d": "", "le": edge(&genuine) });
    let below = w.issue(&mut holder, None, Some(edges));
    trusted(&w, &below, &root.pre);
    let iss = tel::issue(genuine.said(), &rd, DT).unwrap();
    let rev = tel::revoke(genuine.said(), &rd, iss.said(), DT).unwrap();
    w.anchor(&mut root, seal(rev.pre(), 1, rev.said()));
    w.registries.process(rev, &w.log).unwrap();
    let report = w.trusting(&genuine, &[&root.pre]);
    assert!(!report.ok && report.problems.iter().any(|p| p.contains("revoked")));
    let report = w.trusting(&below, &[&root.pre]);
    assert!(!report.ok && report.trusted.is_none());
}

#[test]
fn a_report_says_how_old_its_word_on_revocation_is() {
    let mut w = World::new();
    let (mut root, mut holder) = (w.party(10), w.party(20));
    let (first, second) = (w.registry(&mut root), w.registry(&mut holder));
    let genuine = w.issue_in(&mut root, Some(&holder.pre), None, Some(&first));
    let edges = json!({ "d": "", "le": edge(&genuine) });
    let below = w.issue_in(&mut holder, None, Some(edges), Some(&second));
    let ask = |a: Option<&str>, b: Option<&str>| {
        let asked = |id: &str| match id == first {
            true => a.map(String::from),
            false => b.map(String::from),
        };
        w.under(
            &below,
            &Policy {
                trusted: None,
                asked: Some(&asked),
            },
        )
    };
    // The oldest in the chain counts, by the instant and not by the text: 09:30 at +02:00 is
    // before 08:00 in UTC.
    let (late, early) = (
        "2026-12-24T08:00:00.000000+00:00",
        "2026-12-24T09:30:00.000000+02:00",
    );
    let report = ask(Some(early), Some(late));
    assert!(report.ok, "{:?}", report.problems);
    assert_eq!(report.asked_at.as_deref(), Some(late));
    assert_eq!(report.state_as_of(), Some(early));
    assert!(!report.unchecked.iter().any(|u| u.contains("last asked")));
    // Where one is not known, neither is the chain's, and the report names the registry.
    for (report, registry) in [
        (ask(Some(early), None), &second),
        (ask(None, Some(late)), &first),
    ] {
        assert!(report.ok);
        assert_eq!(report.state_as_of(), None);
        let said: Vec<_> = report
            .unchecked
            .iter()
            .filter(|u| u.contains("last asked"))
            .collect();
        assert!(said.len() == 1 && said[0].contains(registry), "{said:?}");
    }
    // A time that cannot be read is a problem, never a time that is passed over.
    let report = ask(Some(early), Some("yesterday"));
    assert!(!report.ok && report.asked_at.is_none());
    assert_eq!(report.state_as_of(), None);
    // A credential with no registry has no state to ask for.
    let sealed = w.issue(&mut root, None, None);
    let report = w.under(&sealed, &Policy::default());
    assert_eq!(report.state_as_of(), None);
    assert!(!report.unchecked.iter().any(|u| u.contains("last asked")));
}

#[test]
fn a_report_lists_each_credential_whose_schema_was_not_run() {
    let mut w = World::new();
    let (mut root, mut holder) = (w.party(10), w.party(20));
    let genuine = w.issue(&mut root, Some(&holder.pre), None);
    let edges = json!({ "d": "", "a": edge(&genuine), "b": edge(&genuine) });
    let below = w.issue(&mut holder, None, Some(edges));
    let report = w.under(&below, &Policy::default());
    let skipped: Vec<_> = report
        .unchecked
        .iter()
        .filter(|u| u.contains("schema"))
        .collect();
    // Each once, however many edges lead to it.
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    for credential in [&genuine, &below] {
        assert!(skipped.iter().any(|u| u.contains(credential.said())));
    }
    // With schemas given and this one not among them, that is a problem, as before.
    let find = |said: &str| w.held.iter().find(|c| c.said() == said).cloned();
    let report = credential_with(
        &below,
        &Held {
            log: &w.log,
            registries: &w.registries,
            states: &w.states,
            credentials: &find,
            schemas: Some(&|_| None),
        },
    );
    assert!(!report.ok && !report.unchecked.iter().any(|u| u.contains("schema")));
}
