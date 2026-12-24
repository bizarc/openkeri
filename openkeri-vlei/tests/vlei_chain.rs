//! The vLEI chain GLEIF's own tooling makes, held to every rule.
//!
//! `interop/vlei/make-chain.sh` makes it, and the `vlei` job in `.github/workflows/ci.yml` runs it
//! and then these tests, which are ignored unless asked for:
//!
//! ```text
//! VLEI_CHAIN=/path/to/chain cargo test -p openkeri-vlei --test vlei_chain -- --ignored
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;

use openkeri::acdc::{Credential, Signed};
use openkeri::event::Message;
use openkeri::kel::{Log, Source};
use openkeri::registry;
use openkeri::said;
use openkeri::tel::Registries;
use openkeri::verify::Held;
use openkeri_vlei::{judge, KeyRules, Kind, Outcome, Policy, Root, Rule, Verdict};
use serde_json::Value;

const LINKS: [(&str, Kind); 6] = [
    ("qvi", Kind::Qvi),
    ("le", Kind::LegalEntity),
    ("oor_auth", Kind::OorAuthorization),
    ("oor", Kind::Oor),
    ("ecr_auth", Kind::EcrAuthorization),
    ("ecr", Kind::Ecr),
];

/// The rules on keys that the test identifiers of GLEIF's script do not keep. Its QVI has two
/// members where three are asked for, each group has one witness where five are, and the QVI does
/// not state that it does not delegate.
const NOT_KEPT: [Rule; 4] = [
    Rule::GleifWitnesses,
    Rule::QviKeys,
    Rule::QviWitnesses,
    Rule::QviDelegates,
];

fn read(name: &str) -> Vec<u8> {
    let made = std::env::var("VLEI_CHAIN")
        .expect("VLEI_CHAIN names the directory interop/vlei/make-chain.sh wrote");
    let path = PathBuf::from(made).join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{} is read: {e}", path.display()))
}

fn named(kind: &str, name: &str) -> String {
    let summary: Value = serde_json::from_slice(&read("summary.json")).unwrap();
    let said = summary[kind][name].as_str();
    said.unwrap_or_else(|| panic!("summary.json names {kind} {name}"))
        .to_string()
}

struct Verifier {
    log: Log,
    registries: Registries,
    credentials: BTreeMap<String, Credential>,
}

impl Verifier {
    /// What the person holds: the root's log, and each role credential with all above it.
    fn new() -> Self {
        let mut verifier = Self {
            log: Log::new(),
            registries: Registries::new(),
            credentials: BTreeMap::new(),
        };
        for file in ["root.cesr", "oor.cesr", "ecr.cesr"] {
            verifier.take(file);
        }
        verifier
    }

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
                    let signed = Signed::of(message).unwrap().expect("a credential");
                    let said = signed.credential.said().to_string();
                    self.credentials.insert(said, signed.credential);
                }
            }
            self.registries.retry(&self.log);
        }
    }

    fn judge(&self, credential: &Credential, policy: &Policy) -> Verdict {
        judge(
            credential,
            &Held {
                log: &self.log,
                registries: &self.registries,
                states: &registry::Registries::new(),
                credentials: &|said| self.credentials.get(said).cloned(),
                schemas: None,
            },
            policy,
            None,
        )
    }

    fn link(&self, name: &str, policy: &Policy) -> Verdict {
        self.judge(&self.credentials[&named("credentials", name)], policy)
    }
}

/// GLEIF's root and external identifier, with the rules on keys reported.
fn policy(root: &str, external: &str) -> Policy {
    Policy {
        key_rules: KeyRules::Reported,
        ..Policy::new(vec![Root {
            root: named("identifiers", root),
            external: vec![named("identifiers", external)],
        }])
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn every_link_is_a_valid_vlei_and_the_test_keys_are_reported() {
    let verifier = Verifier::new();
    let policy = policy("root", "geda");
    for (name, kind) in LINKS {
        let verdict = verifier.link(name, &policy);
        assert!(verdict.ok, "{name}: {:#}", verdict.to_json());
        assert_eq!(verdict.reported(), NOT_KEPT, "{name}");
        let facts = verdict.facts.unwrap();
        assert_eq!(facts.kind, kind);
        assert_eq!(facts.root, named("identifiers", "root"));
        assert_eq!(facts.external, named("identifiers", "geda"));
        assert_eq!(facts.qvi, named("identifiers", "qvi"));
        eprintln!("{name}: {kind} for {} is valid", facts.lei);

        // Under the rules as they stand, the same chain is refused for those and nothing else.
        let enforced = Policy {
            key_rules: KeyRules::Enforced,
            ..policy.clone()
        };
        let verdict = verifier.link(name, &enforced);
        assert!(!verdict.ok, "{name}");
        assert_eq!(verdict.failed(), NOT_KEPT, "{name}");
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_chain_under_another_root_is_refused() {
    let verifier = Verifier::new();
    for (name, _) in LINKS {
        for (root, external, rule) in [
            ("root", "qvi", Rule::ExternalIssuer),
            ("le", "geda", Rule::RootDelegation),
        ] {
            let verdict = verifier.link(name, &policy(root, external));
            assert_eq!(verdict.failed(), [rule], "{name}");
        }
    }
}

#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_chain_with_a_link_revoked_or_withheld_is_refused_for_it() {
    let policy = policy("root", "geda");
    for (revoked, file, above) in [
        ("le", "le-revoked.cesr", &["qvi"][..]),
        ("qvi", "qvi-revoked.cesr", &[]),
    ] {
        let mut verifier = Verifier::new();
        verifier.take(file);
        for (name, _) in LINKS {
            let verdict = verifier.link(name, &policy);
            if above.contains(&name) {
                assert!(verdict.ok, "{name}");
                continue;
            }
            assert_eq!(verdict.failed(), [Rule::NotRevoked], "{name}");
            let [found] = &verdict.revoked[..] else {
                panic!("one revocation: {:?}", verdict.revoked);
            };
            assert_eq!(found.credential, named("credentials", revoked));
            assert!(found.dated.is_some());
        }
    }
    let mut verifier = Verifier::new();
    verifier.credentials.remove(&named("credentials", "le"));
    for name in ["oor_auth", "oor", "ecr_auth", "ecr"] {
        assert_eq!(
            verifier.link(name, &policy).failed(),
            [Rule::Chain],
            "{name}"
        );
    }
}

/// GLEIF's rules files, used as they are, put one digest in every credential, and it is the
/// digest of no published text. In full, openkeri does not read such a credential; by the
/// digest alone, the rule on the rules section refuses it.
#[test]
#[ignore = "needs a chain made by interop/vlei/make-chain.sh"]
fn a_credential_with_the_digest_of_the_issuing_scripts_is_refused() {
    let verifier = Verifier::new();
    let policy = policy("root", "geda");
    for (name, _) in LINKS {
        let digest = Value::from("EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU");
        let made = &verifier.credentials[&named("credentials", name)];
        let remade = |change: &dyn Fn(&mut Value)| {
            let mut sad = made.sad.clone();
            change(&mut sad["r"]);
            Credential::parse(&said::serialize(&said::saidify(&sad, &["d"]).unwrap()))
        };
        assert!(remade(&|r| r["d"] = digest.clone()).is_err(), "{name}");
        let compact = remade(&|r| *r = digest.clone()).unwrap();
        let verdict = verifier.judge(&compact, &policy);
        let of_it = |c: &&openkeri_vlei::Check| c.credential == compact.said();
        let rules = verdict.checks.iter().filter(of_it);
        let mut rules = rules.filter(|c| c.rule == Rule::Rules);
        assert_eq!(rules.next().unwrap().outcome, Outcome::Failed, "{name}");
    }
}
