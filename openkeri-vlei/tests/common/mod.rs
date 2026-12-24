//! A vLEI chain that keeps every rule, made in memory, with a place to change any one thing.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use openkeri::acdc::{credential, Credential, Signed, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{incept, interact, rotate, seal, Event, Inception, Message, Rotation};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Algorithm, Signer};
use openkeri::registry;
use openkeri::said;
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::threshold::Threshold;
use openkeri::verify::Held;
use openkeri_vlei::{judge, Kind, Policy, Root, Rule, Verdict};
use serde_json::{json, Value};

pub const DT: &str = "2026-12-24T10:00:00.000000+00:00";
pub const REVOKED: &str = "2026-12-25T10:00:00.000000+00:00";
pub const QVI_LEI: &str = "254900OPPU84GM83MG36";
pub const LEI: &str = "875500ELOZEL05BVXV37";
pub const OTHER_LEI: &str = "54930084UKLVMY22DS16";
pub const NAME: &str = "John Doe";
pub const OFFICIAL: &str = "Chief Executive Officer";
pub const ENGAGEMENT: &str = "Project Manager";

/// How one party keeps its keys.
#[derive(Clone, PartialEq)]
pub struct Keys {
    pub count: u8,
    pub threshold: u64,
    pub witnesses: u8,
    pub witness_threshold: u64,
    pub config: Vec<String>,
    pub algorithm: Algorithm,
    /// The party that delegates it.
    pub delegator: Option<&'static str>,
    /// Whether it commits to next keys. Without them, the identifier cannot rotate.
    pub next: bool,
}

impl Keys {
    fn group(count: u8, threshold: u64) -> Self {
        Self {
            count,
            threshold,
            witnesses: 5,
            witness_threshold: 4,
            config: vec![],
            algorithm: Algorithm::Ed25519,
            delegator: None,
            next: true,
        }
    }
}

#[derive(Clone)]
pub struct Party {
    pub name: &'static str,
    pub pre: String,
    pub registry: String,
    keys: Keys,
    seed: u8,
    sn: u128,
    prior: String,
}

type Edit = Box<dyn Fn(Kind, &mut Terms, &World)>;
type Reshape = Box<dyn Fn(Kind, &mut openkeri::said::Sad)>;

/// What the chain is made from. The default keeps every rule.
pub struct Plan {
    pub root: Keys,
    pub geda: Keys,
    pub qvi: Keys,
    pub le: Keys,
    pub person: Keys,
    /// Changes a credential's terms before it is made.
    pub edit: Edit,
    /// Changes the credential itself, whose digest is then made again.
    pub reshape: Reshape,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            root: Keys::group(3, 2),
            geda: Keys {
                delegator: Some("root"),
                ..Keys::group(3, 2)
            },
            qvi: Keys {
                delegator: Some("geda"),
                config: vec!["DND".into()],
                ..Keys::group(3, 2)
            },
            le: Keys::group(2, 2),
            person: Keys {
                witnesses: 0,
                witness_threshold: 0,
                ..Keys::group(1, 1)
            },
            edit: Box::new(|_, _, _| {}),
            reshape: Box::new(|_, _| {}),
        }
    }
}

#[derive(Clone)]
pub struct World {
    pub log: Log,
    pub registries: tel::Registries,
    pub states: registry::Registries,
    pub parties: Vec<Party>,
    /// Every credential made, with the name of its place in the chain.
    pub made: Vec<(&'static str, Kind, Credential)>,
}

/// A signer, made once: making one is as slow as signing, and each chain asks for the same.
fn cached(seed: [u8; 32], algorithm: Algorithm, transferable: bool) -> Arc<Signer> {
    type Made = HashMap<([u8; 32], &'static str), Arc<Signer>>;
    static MADE: OnceLock<Mutex<Made>> = OnceLock::new();
    let key = (seed, algorithm.key_code(transferable));
    let mut made = MADE.get_or_init(Default::default).lock().unwrap();
    let make = || Arc::new(Signer::new(algorithm, &seed, transferable).unwrap());
    made.entry(key).or_insert_with(make).clone()
}

fn signer(seed: u8, key: u8, algorithm: Algorithm) -> Arc<Signer> {
    let mut bytes = [seed; 32];
    bytes[31] = key;
    cached(bytes, algorithm, true)
}

fn witness(n: u8) -> Arc<Signer> {
    cached([200 + n; 32], Algorithm::Ed25519, false)
}

impl World {
    /// The chain: the QVI's credential (`qvi`), the legal entity's (`le`), both authorizations
    /// (`oor-auth`, `ecr-auth`), both role credentials (`oor`, `ecr`), and an engagement role
    /// that the legal entity issues itself (`ecr-direct`).
    pub fn new(plan: &Plan) -> Self {
        static HONEST: OnceLock<World> = OnceLock::new();
        let honest = Plan::default();
        let parties = |p: &Plan| [&p.root, &p.geda, &p.qvi, &p.le, &p.person].map(Keys::clone);
        // Where every party keeps its keys as the rules ask, the parties are made once.
        let mut world = if parties(plan) == parties(&honest) {
            HONEST.get_or_init(|| Self::parties(plan)).clone()
        } else {
            Self::parties(plan)
        };
        world.chain(plan);
        world
    }

    fn parties(plan: &Plan) -> Self {
        let mut world = Self {
            log: Log::new(),
            registries: tel::Registries::new(),
            states: registry::Registries::new(),
            parties: vec![],
            made: vec![],
        };
        for (name, keys) in [
            ("root", &plan.root),
            ("geda", &plan.geda),
            ("qvi", &plan.qvi),
            ("le", &plan.le),
            ("person", &plan.person),
        ] {
            world.join(name, keys);
        }
        let honest = Plan::default();
        // Parties that keep every rule and have no place in the chain.
        world.join("other-geda", &honest.geda);
        world.join("other-qvi", &honest.qvi);
        world.join("other-person", &honest.person);
        world
    }

    fn chain(&mut self, plan: &Plan) {
        for (place, kind, issuer, holder, edge) in [
            ("qvi", Kind::Qvi, "geda", "qvi", None),
            ("le", Kind::LegalEntity, "qvi", "le", Some("qvi")),
            ("oor-auth", Kind::OorAuthorization, "le", "qvi", Some("le")),
            ("oor", Kind::Oor, "qvi", "person", Some("oor-auth")),
            ("ecr-auth", Kind::EcrAuthorization, "le", "qvi", Some("le")),
            ("ecr", Kind::Ecr, "qvi", "person", Some("ecr-auth")),
            ("ecr-direct", Kind::Ecr, "le", "person", Some("le")),
        ] {
            let mut terms = self.terms(kind, issuer, holder, edge);
            (plan.edit)(kind, &mut terms, self);
            let mut sad = credential(&terms).unwrap().sad;
            (plan.reshape)(kind, &mut sad);
            let sad = said::saidify(&sad, &["d"]).unwrap();
            let made = Credential::parse(&said::serialize(&sad)).unwrap();
            self.issue(&made);
            self.made.push((place, kind, made));
        }
    }

    fn terms(&self, kind: Kind, issuer: &str, holder: &str, edge: Option<&'static str>) -> Terms {
        let mut data = json!({ "LEI": if kind == Kind::Qvi { QVI_LEI } else { LEI } });
        if matches!(kind, Kind::OorAuthorization | Kind::EcrAuthorization) {
            data["AID"] = json!(self.party("person").pre);
        }
        match kind.role_field() {
            Some("officialRole") => {
                data["personLegalName"] = json!(NAME);
                data["officialRole"] = json!(OFFICIAL);
            }
            Some(_) => {
                data["personLegalName"] = json!(NAME);
                data["engagementContextRole"] = json!(ENGAGEMENT);
            }
            None => {}
        }
        let private = kind == Kind::Ecr;
        let nonce = private.then(|| "0ABhY2Rjc3BlY3dvcmtyYXdh".to_string());
        Terms {
            issuer: self.party(issuer).pre.clone(),
            schema: kind.schema().into(),
            registry: Some(self.party(issuer).registry.clone()),
            recipient: Some(self.party(holder).pre.clone()),
            nonce,
            dt: DT.into(),
            data: data.as_object().unwrap().clone(),
            edges: edge.map(|place| self.edge(kind, place)),
            rules: Some(Value::Object(kind.rules().unwrap())),
            ..Terms::default()
        }
    }

    fn edge(&self, from: Kind, place: &str) -> Value {
        let far = self.credential(place);
        let name = from
            .edges()
            .iter()
            .find(|(_, kind)| kind.schema() == far.schema())
            .unwrap()
            .0;
        let mut edge = json!({ "n": far.said(), "s": far.schema() });
        if name == "auth" {
            edge["o"] = json!("I2I");
        }
        json!({ "d": "", name: edge })
    }

    pub fn party(&self, name: &str) -> &Party {
        self.parties.iter().find(|p| p.name == name).unwrap()
    }

    pub fn credential(&self, place: &str) -> &Credential {
        &self.made.iter().find(|(p, ..)| *p == place).unwrap().2
    }

    fn join(&mut self, name: &'static str, keys: &Keys) {
        let seed = self.parties.len() as u8 + 1;
        let public = |from: u8| -> Vec<String> {
            (0..keys.count)
                .map(|n| signer(seed, from + n, keys.algorithm).public_key())
                .collect()
        };
        let next: Vec<String> = public(100).iter().map(|key| key_digest(key)).collect();
        let delegator = keys.delegator.map(|name| self.party(name).pre.clone());
        let icp = incept(&Inception {
            keys: public(0),
            threshold: Threshold::Simple(keys.threshold),
            next_threshold: Threshold::Simple(if keys.next { keys.threshold } else { 0 }),
            next: if keys.next { next } else { vec![] },
            witnesses: (0..keys.witnesses)
                .map(|n| witness(n).public_key())
                .collect(),
            witness_threshold: keys.witness_threshold,
            config: keys.config.clone(),
            data: vec![],
            self_addressing: true,
            delegator,
        })
        .unwrap();
        if let Some(delegator) = keys.delegator {
            self.anchor(delegator, seal(icp.pre(), 0, icp.said()));
        }
        self.parties.push(Party {
            name,
            pre: icp.pre().into(),
            registry: String::new(),
            keys: keys.clone(),
            seed,
            sn: 0,
            prior: icp.said().into(),
        });
        self.accept(name, icp, 0);
        if name.contains("person") {
            return;
        }
        let vcp = tel::registry_incept(&self.party(name).pre, "0ABhY2Rjc3BlY3dvcmtyYXdh").unwrap();
        self.anchor(name, seal(vcp.pre(), 0, vcp.said()));
        self.place(name).registry = vcp.pre().to_string();
        self.registries.process(vcp, &self.log).unwrap();
    }

    fn place(&mut self, name: &str) -> &mut Party {
        self.parties.iter_mut().find(|p| p.name == name).unwrap()
    }

    /// Signs by as many keys of the party, from `from` on, and as many witnesses, as its
    /// thresholds ask.
    fn accept(&mut self, name: &str, event: Event, from: u8) {
        let party = self.party(name);
        let signatures = (0..party.keys.threshold as u8)
            .map(|n| {
                signer(party.seed, from + n, party.keys.algorithm)
                    .sign_indexed(&event.raw, n.into())
            })
            .collect();
        let receipts = (0..party.keys.witness_threshold as u8)
            .map(|n| IndexedSignature::both(n.into(), witness(n).sign(&event.raw)))
            .collect();
        let mut message = Message::new(event, signatures);
        message.witness_signatures = receipts;
        self.log.process(message).unwrap();
    }

    fn anchor(&mut self, name: &str, data: Value) {
        let party = self.party(name);
        let ixn = interact(&party.pre, party.sn + 1, &party.prior, vec![data]).unwrap();
        let prior = ixn.said().to_string();
        self.accept(name, ixn, 0);
        let party = self.place(name);
        party.sn += 1;
        party.prior = prior;
    }

    /// Rotates a party to no next keys: its identifier is abandoned.
    pub fn abandon(&mut self, name: &str) {
        let party = self.party(name);
        let keys = (0..party.keys.count)
            .map(|n| signer(party.seed, 100 + n, party.keys.algorithm).public_key())
            .collect();
        let rot = rotate(&Rotation {
            pre: party.pre.clone(),
            sn: party.sn + 1,
            prior: party.prior.clone(),
            keys,
            threshold: Threshold::Simple(party.keys.threshold),
            next: vec![],
            next_threshold: Threshold::Simple(0),
            witness_threshold: party.keys.witness_threshold,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        self.accept(name, rot, 100);
    }

    fn issuer_of(&self, credential: &Credential) -> &'static str {
        let by = |p: &&Party| p.pre == credential.issuer();
        self.parties.iter().find(by).unwrap().name
    }

    /// Issues in the registry the credential names, where it names its issuer's.
    fn issue(&mut self, credential: &Credential) {
        let name = self.issuer_of(credential);
        let iss = tel::issue(credential.said(), &self.party(name).registry.clone(), DT).unwrap();
        self.anchor(name, seal(iss.pre(), 0, iss.said()));
        self.registries.process(iss, &self.log).unwrap();
    }

    pub fn revoke(&mut self, place: &str) {
        let credential = self.credential(place).clone();
        let name = self.issuer_of(&credential);
        let registry = self.party(name).registry.clone();
        let iss = tel::issue(credential.said(), &registry, DT).unwrap();
        let rev = tel::revoke(credential.said(), &registry, iss.said(), REVOKED).unwrap();
        self.anchor(name, seal(rev.pre(), 1, rev.said()));
        self.registries.process(rev, &self.log).unwrap();
    }

    /// The chain above a credential, and the credential, as one stream: every log, every
    /// registry, and each credential with the event that issued it.
    pub fn stream(&self, place: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for party in &self.parties {
            for message in self.log.read(&party.pre).unwrap().unwrap().messages() {
                out.extend(message.unwrap().encode_bytes().unwrap());
            }
        }
        let registries = self.parties.iter().filter(|p| !p.registry.is_empty());
        for party in registries {
            let events = self.registries.replay(&party.registry, None, &self.log);
            for message in events.unwrap() {
                out.extend(message.encode_bytes().unwrap());
            }
        }
        let mut chain = vec![self.credential(place)];
        while let Some(edge) = chain.last().unwrap().edges().first() {
            let far = self.made.iter().find(|(.., c)| c.said() == edge.said);
            chain.push(&far.unwrap().2);
        }
        for credential in chain.iter().rev() {
            let iss = tel::issue(credential.said(), credential.registry().unwrap(), DT).unwrap();
            let mut signed = Signed::new((*credential).clone());
            signed.message.seals = vec![Seal::Event {
                i: iss.pre().into(),
                s: 0,
                d: iss.said().into(),
            }];
            out.extend(signed.encode().unwrap());
        }
        out
    }

    pub fn withhold(&mut self, place: &str) {
        self.made.retain(|(p, ..)| *p != place);
    }

    /// The policy that names this chain's root and external identifier.
    pub fn policy(&self) -> Policy {
        Policy::new(vec![Root {
            root: self.party("root").pre.clone(),
            external: vec![self.party("geda").pre.clone()],
        }])
    }

    pub fn judge(&self, place: &str, policy: &Policy) -> Verdict {
        self.judge_asked(self.credential(place), policy, None)
    }

    pub fn judge_asked(
        &self,
        credential: &Credential,
        policy: &Policy,
        asked: Option<&str>,
    ) -> Verdict {
        let find = |said: &str| {
            let found = self.made.iter().find(|(.., c)| c.said() == said);
            found.map(|(.., c)| c.clone())
        };
        let times = |_: &str| asked.map(str::to_string);
        judge(
            credential,
            &Held {
                log: &self.log,
                registries: &self.registries,
                states: &self.states,
                credentials: &find,
                schemas: None,
            },
            policy,
            Some(&times),
        )
    }

    /// Holds that `place` breaks this rule and no other, and that every other place whose rules
    /// do not depend on it is still valid is for the caller to check.
    #[track_caller]
    pub fn breaks_only(&self, place: &str, policy: &Policy, rule: Rule) -> Verdict {
        let verdict = self.judge(place, policy);
        assert_breaks_only(&verdict, rule);
        verdict
    }
}

#[track_caller]
pub fn assert_breaks_only(verdict: &Verdict, rule: Rule) {
    assert_eq!(verdict.failed(), [rule], "{:#}", verdict.to_json());
    assert_eq!(verdict.first_failure().map(|c| c.rule), Some(rule));
    assert!(!verdict.ok);
    assert!(verdict.facts.is_none());
}

/// The places of the chain, from the top down.
pub const PLACES: [&str; 7] = [
    "qvi",
    "le",
    "oor-auth",
    "oor",
    "ecr-auth",
    "ecr",
    "ecr-direct",
];
