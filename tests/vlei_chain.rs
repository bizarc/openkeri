//! A vLEI credential chain made by GLEIF's own tooling, verified link by link.
//!
//! `interop/vlei/make-chain.sh` makes the chain with GLEIF's keripy and GLEIF's own workflow
//! script, and the `vlei` job in `.github/workflows/ci.yml` runs it and then these tests.
//! They are ignored unless asked for, since they need what it writes:
//!
//! ```text
//! VLEI_CHAIN=/path/to/chain cargo test --test vlei_chain -- --ignored
//! ```
//!
//! `interop/vlei/README.md` draws the chain and says what is checked.

use std::collections::BTreeMap;
use std::path::PathBuf;

use openkeri::acdc::{Credential, Signed};
use openkeri::event::Message;
use openkeri::kel::{Log, Source};
use openkeri::registry;
use openkeri::routed::Checked;
use openkeri::said;
use openkeri::schema;
use openkeri::tel::{Registries, Status};
use openkeri::verify::{credential_under, Held, Policy, Report};
use serde_json::Value;

const QVI: &str = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const LE: &str = "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY";
const OOR_AUTH: &str = "EKA57bKBKxr_kN7iN5i7lMUxpMG-s19dRcmov1iDxz-E";
const OOR: &str = "EBNaNu-M9P5cgrnfl2Fvymy4E_jvxxyjb70PRtiANlJy";
const ECR_AUTH: &str = "EH6ekLjSr8V32WyFbGe1zXjTzFs9PkTYmupJ9H65O14g";
const ECR: &str = "EEy9PkikFcANV1l7EHukCeXqrzT1hNZjGlUk7wuMO5jw";

/// One link: its name in `summary.json`, its published schema, who issued it to whom, and the
/// edge it hangs from.
struct Link {
    name: &'static str,
    schema: &'static str,
    issuer: &'static str,
    recipient: &'static str,
    edge: Option<(&'static str, &'static str)>,
}

/// The chain from the top down.
const LINKS: [Link; 6] = [
    Link {
        name: "qvi",
        schema: QVI,
        issuer: "geda",
        recipient: "qvi",
        edge: None,
    },
    Link {
        name: "le",
        schema: LE,
        issuer: "qvi",
        recipient: "le",
        edge: Some(("qvi", "qvi")),
    },
    Link {
        name: "oor_auth",
        schema: OOR_AUTH,
        issuer: "le",
        recipient: "qvi",
        edge: Some(("le", "le")),
    },
    Link {
        name: "oor",
        schema: OOR,
        issuer: "qvi",
        recipient: "person",
        edge: Some(("auth", "oor_auth")),
    },
    Link {
        name: "ecr_auth",
        schema: ECR_AUTH,
        issuer: "le",
        recipient: "qvi",
        edge: Some(("le", "le")),
    },
    Link {
        name: "ecr",
        schema: ECR,
        issuer: "qvi",
        recipient: "person",
        edge: Some(("auth", "ecr_auth")),
    },
];

fn made(name: &str) -> PathBuf {
    let made = std::env::var("VLEI_CHAIN")
        .expect("VLEI_CHAIN names the directory interop/vlei/make-chain.sh wrote");
    PathBuf::from(made).join(name)
}

fn read(name: &str) -> Vec<u8> {
    let path = made(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{} is read: {e}", path.display()))
}

/// The digest `summary.json` gives for a party (`identifiers`) or a link (`credentials`).
fn named(kind: &str, name: &str) -> String {
    let summary: Value = serde_json::from_slice(&read("summary.json")).unwrap();
    let said = summary[kind][name].as_str();
    said.unwrap_or_else(|| panic!("summary.json names {kind} {name}"))
        .to_string()
}

/// A verifier that starts with nothing but the published schemas.
struct Verifier {
    log: Log,
    registries: Registries,
    credentials: BTreeMap<String, Signed>,
    schemas: BTreeMap<String, Value>,
}

impl Verifier {
    fn new() -> Self {
        let mut schemas = BTreeMap::new();
        for file in std::fs::read_dir(made("schemas")).unwrap() {
            let text = std::fs::read(file.unwrap().path()).unwrap();
            let held: Value = serde_json::from_slice(&text).unwrap();
            let map = held.as_object().unwrap();
            schema::check(map).expect("a published schema holds its own digest");
            schemas.insert(schema::said(map).unwrap().to_string(), held);
        }
        Self {
            log: Log::new(),
            registries: Registries::new(),
            credentials: BTreeMap::new(),
            schemas,
        }
    }

    /// Takes in a stream as `kli export` or `kli vc export --full` writes it. What depends on a
    /// later part of the stream waits for it.
    fn take(&mut self, file: &str) {
        for message in Message::parse_bytes(&read(file)).expect("the stream parses") {
            match message.event.ilk() {
                "icp" | "rot" | "ixn" | "dip" | "drt" => {
                    self.log.receive(message, Source::Remote).unwrap();
                }
                "vcp" | "vrt" | "iss" | "rev" | "bis" | "brv" => {
                    self.registries.receive(message, &self.log).unwrap();
                }
                _ => {
                    let signed = Signed::of(message)
                        .unwrap()
                        .expect("what is not an event is a credential");
                    let said = signed.credential.said().to_string();
                    self.credentials.insert(said, signed);
                }
            }
            self.registries.retry(&self.log);
        }
    }

    /// Everything the person holds: the root's log, and each role credential with the
    /// credentials, logs and registries above it.
    fn with_the_chain() -> Self {
        let mut verifier = Self::new();
        for file in ["root.cesr", "oor.cesr", "ecr.cesr"] {
            verifier.take(file);
        }
        verifier
    }

    fn credential(&self, link: &str) -> &Credential {
        let said = named("credentials", link);
        let held = self.credentials.get(&said);
        &held
            .unwrap_or_else(|| panic!("{link} is in the export"))
            .credential
    }

    fn report(&self, link: &str) -> Report {
        self.report_under(link, &Policy::default())
    }

    fn report_under(&self, link: &str, policy: &Policy) -> Report {
        credential_under(
            self.credential(link),
            &Held {
                log: &self.log,
                registries: &self.registries,
                states: &registry::Registries::new(),
                credentials: &|said| self.credentials.get(said).map(|s| s.credential.clone()),
                schemas: Some(&|said| self.schemas.get(said).cloned()),
            },
            policy,
        )
    }

    /// The links that verify, from the top down.
    fn verified(&self) -> Vec<&'static str> {
        LINKS
            .iter()
            .map(|link| link.name)
            .filter(|name| self.report(name).ok)
            .collect()
    }
}

/// Why a credential is refused, followed down its edges: each report above the cause says only
/// that the credential its edge names does not verify. Gives the credential the cause is in, and
/// the cause, which is the one problem there.
fn cause(report: &Report) -> (&str, &str) {
    assert!(!report.ok, "{} is refused", report.said);
    let [problem] = &report.problems[..] else {
        panic!("{}: one problem, not {:?}", report.said, report.problems);
    };
    match &report.edges[..] {
        [(_, Some(below))] if problem.ends_with("names does not verify.") => cause(below),
        _ => (&report.said, problem),
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn every_link_of_a_vlei_chain_verifies() {
    let verifier = Verifier::with_the_chain();
    assert_eq!(verifier.credentials.len(), LINKS.len());
    assert!(verifier.log.escrowed().is_empty(), "no key event waits");
    assert_eq!(
        verifier.registries.escrowed().count(),
        0,
        "no registry event waits"
    );

    for link in &LINKS {
        let name = link.name;
        let credential = verifier.credential(name);
        assert_eq!(credential.schema(), link.schema, "{name}");
        assert_eq!(
            credential.issuer(),
            named("identifiers", link.issuer),
            "{name}"
        );
        assert_eq!(
            credential.recipient(),
            Some(named("identifiers", link.recipient).as_str()),
            "{name}"
        );
        let edges = credential.edges();
        let edges: Vec<_> = edges
            .iter()
            .map(|e| (e.name.clone(), e.said.clone()))
            .collect();
        let expected: Vec<_> = link
            .edge
            .iter()
            .map(|(edge, to)| (edge.to_string(), named("credentials", to)))
            .collect();
        assert_eq!(edges, expected, "{name}");

        // The place the credential came with, in its issuer's log, seals it.
        let signed = &verifier.credentials[credential.said()];
        assert!(
            matches!(signed.authenticate(&verifier.log).unwrap(), Checked::By(_)),
            "{name}"
        );
        let report = verifier.report(name);
        assert!(report.ok, "{name}: {:?}", report.problems);
        assert!(matches!(report.status, Status::Issued { .. }), "{name}");
        assert_eq!(report.edges.len(), expected.len(), "{name}");
        eprintln!("{name}: {} verifies", report.said);
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_vlei_chain_leads_back_to_the_issuer_of_its_first_credential() {
    let verifier = Verifier::with_the_chain();
    let under = |link: &str, root: &str| {
        let trusted = [named("identifiers", root)];
        verifier.report_under(
            link,
            &Policy {
                trusted: Some(&trusted),
                asked: None,
            },
        )
    };
    for link in &LINKS {
        let report = under(link.name, "geda");
        assert!(report.ok, "{}: {:?}", link.name, report.problems);
        assert_eq!(report.trusted, Some(named("identifiers", "geda")));
        // The person is no issuer, and the root delegates the GEDA and issues nothing itself.
        for other in ["person", "root"] {
            assert!(!under(link.name, other).ok, "{} under {other}", link.name);
        }
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn the_issuers_of_a_vlei_chain_are_delegated_down_from_the_root() {
    let verifier = Verifier::with_the_chain();
    for (delegate, delegator) in [
        ("qvi", Some("geda")),
        ("geda", Some("root")),
        ("root", None),
        ("le", None),
    ] {
        let kel = verifier.log.kel(&named("identifiers", delegate));
        let kel = kel.unwrap_or_else(|| panic!("{delegate}'s log is held"));
        let state = kel.state().unwrap();
        let delegator = delegator.map(|name| named("identifiers", name));
        assert_eq!(state.delegator, delegator, "{delegate}");
        assert_eq!(state.keys.len(), 2, "{delegate} is a group of two");
    }

    // Without the root's log, the GEDA's inception waits for its approval, and nothing below
    // it verifies.
    let mut rootless = Verifier::new();
    rootless.take("oor.cesr");
    rootless.take("ecr.cesr");
    assert_eq!(rootless.verified(), [""; 0]);
    rootless.take("root.cesr");
    assert_eq!(rootless.verified(), LINKS.map(|link| link.name));
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_vlei_chain_with_a_link_withheld_is_refused() {
    let mut verifier = Verifier::with_the_chain();
    verifier.credentials.remove(&named("credentials", "le"));
    assert!(verifier.report("qvi").ok);
    for (name, stopped_at) in [
        ("oor_auth", "oor_auth"),
        ("oor", "oor_auth"),
        ("ecr_auth", "ecr_auth"),
        ("ecr", "ecr_auth"),
    ] {
        let report = verifier.report(name);
        let expected = (
            &named("credentials", stopped_at)[..],
            "The credential that the edge 'le' names is not held.",
        );
        assert_eq!(cause(&report), expected, "{name}");
    }
}

/// The rules files GLEIF publishes hold one digest that is the digest of none of them, and
/// `make-chain.sh` corrects it. Each link with that digest put back is refused.
#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_vlei_credential_with_the_published_rules_digest_is_refused() {
    let verifier = Verifier::with_the_chain();
    let mut tried = 0;
    for link in LINKS {
        let mut sad = verifier.credential(link.name).sad.clone();
        let Some(rules) = sad.get_mut("r").and_then(Value::as_object_mut) else {
            continue;
        };
        rules["d"] = "EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU".into();
        let text = said::serialize(&said::saidify(&sad, &["d"]).unwrap());
        let refused = Credential::parse(&text).unwrap_err().to_string();
        assert!(refused.contains("'r' block"), "{}: {refused}", link.name);
        tried += 1;
    }
    assert_eq!(tried, LINKS.len(), "every link has a rules section");
}

/// Each link revoked, on its own: what verified before, what the revocation leaves, and that
/// each credential refused is refused for that revocation and nothing else.
#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_vlei_chain_with_a_revoked_link_is_refused() {
    for (revoked, file, left) in [
        ("le", "le-revoked.cesr", &["qvi"][..]),
        ("qvi", "qvi-revoked.cesr", &[][..]),
    ] {
        let mut verifier = Verifier::with_the_chain();
        assert_eq!(verifier.verified(), LINKS.map(|link| link.name));
        verifier.take(file);
        assert_eq!(verifier.verified(), left, "after {revoked} is revoked");

        let report = verifier.report(revoked);
        assert!(matches!(report.status, Status::Revoked { .. }));
        for link in LINKS.iter().filter(|link| !left.contains(&link.name)) {
            let name = link.name;
            let report = verifier.report(name);
            let expected = (
                &named("credentials", revoked)[..],
                "The credential is revoked.",
            );
            assert_eq!(cause(&report), expected, "{name}");
            if name != revoked {
                assert!(matches!(report.status, Status::Issued { .. }), "{name}");
            }
            eprintln!("{revoked} revoked: {name} is refused for it");
        }
    }
}
