// Chapter 9: verify a chain of credentials. A college issues a degree. An
// employer issues a credential with an edge to the degree. A verifier with no
// keys checks both, then checks again after each of three changes.

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::event::{incept, interact, rotate, seal, Event, Inception, Message, Rotation};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::tel::{self, Registries};
use openkeri::threshold::Threshold;
use openkeri::verify::{self, Report};
use serde_json::{json, Value};

const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const DT: &str = "2027-03-15T00:00:00.000000+00:00";
const LATER: &str = "2027-09-01T00:00:00.000000+00:00";

/// One issuer: its seeds by number, its identifier, its registry, and what it has published.
struct Issuer {
    base: u8,
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
    registry: String,
    messages: Vec<Message>,
    registry_events: Vec<Event>,
}

impl Issuer {
    fn new(base: u8) -> openkeri::Result<Self> {
        let icp = incept(&Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        ))?;
        let vcp = tel::registry_incept(icp.pre(), "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")?;
        let mut issuer = Self {
            base,
            key: 0,
            pre: icp.pre().to_string(),
            sn: 0,
            prior: icp.said().to_string(),
            registry: vcp.pre().to_string(),
            messages: vec![],
            registry_events: vec![],
        };
        issuer.publish(&icp);
        issuer.anchor(vcp, 0)?;
        Ok(issuer)
    }

    /// Signs an event with the key in use and publishes it.
    fn publish(&mut self, event: &Event) {
        let signature = signer(self.base + self.key).sign_indexed(&event.raw, 0);
        self.messages
            .push(Message::new(event.clone(), vec![signature]));
    }

    /// Publishes a registry event, with a seal of it in the issuer's log.
    fn anchor(&mut self, event: Event, sn: u128) -> openkeri::Result<()> {
        let ixn = interact(
            &self.pre,
            self.sn + 1,
            &self.prior,
            vec![seal(event.pre(), sn, event.said())],
        )?;
        self.publish(&ixn);
        self.sn += 1;
        self.prior = ixn.said().to_string();
        self.registry_events.push(event);
        Ok(())
    }

    /// Issues a credential in the registry, and gives it with the digest of its issuance.
    fn issue(
        &mut self,
        data: Value,
        edges: Option<Value>,
    ) -> openkeri::Result<(Credential, String)> {
        let made = credential(&Terms {
            issuer: self.pre.clone(),
            schema: SCHEMA.into(),
            registry: Some(self.registry.clone()),
            dt: DT.into(),
            data: data.as_object().expect("a map").clone(),
            edges,
            ..Terms::default()
        })?;
        let iss = tel::issue(made.said(), &self.registry, DT)?;
        let issuance = iss.said().to_string();
        self.anchor(iss, 0)?;
        Ok((made, issuance))
    }
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A college, an employer, a degree, and a credential that hangs from the degree.
struct Story {
    college: Issuer,
    employer: Issuer,
    degree: Credential,
    degree_issuance: String,
    position: Credential,
}

fn story() -> openkeri::Result<Story> {
    let mut college = Issuer::new(1)?;
    let mut employer = Issuer::new(21)?;
    let (degree, degree_issuance) = college.issue(json!({ "degree": "BSc Mathematics" }), None)?;
    let edges = json!({ "d": "", "degree": { "n": degree.said() } });
    let (position, _) = employer.issue(json!({ "position": "Analyst" }), Some(edges))?;
    Ok(Story {
        college,
        employer,
        degree,
        degree_issuance,
        position,
    })
}

/// What a verifier does: it takes in every message it was handed, with no key of its own, and
/// reports on one credential. It also gives each message it refused, in words.
fn check(issuers: &[&Issuer], held: &[&Credential], asked: &Credential) -> (Report, Vec<String>) {
    let mut log = Log::new();
    let mut refused = vec![];
    for message in issuers.iter().flat_map(|i| &i.messages) {
        if let Err(reason) = log.process(message.clone()) {
            refused.push(reason.to_string());
        }
    }
    let mut registries = Registries::new();
    for event in issuers.iter().flat_map(|i| &i.registry_events) {
        if let Err(reason) = registries.process(event.clone(), &log) {
            refused.push(reason.to_string());
        }
    }
    let resolve = |said: &str| held.iter().find(|c| c.said() == said).map(|c| (*c).clone());
    (
        verify::credential(asked, &log, &registries, &resolve),
        refused,
    )
}

fn show(label: &str, report: &Report) {
    println!("{label}");
    println!("  ok        {}", report.ok);
    for problem in &report.problems {
        println!("  problem   {problem}");
    }
    for (edge, far) in &report.edges {
        match far {
            None => println!("  edge      {}: not held", edge.name),
            Some(far) => {
                println!("  edge      {}: ok {}", edge.name, far.ok);
                for problem in &far.problems {
                    println!("  there     {problem}");
                }
            }
        }
    }
}

fn main() -> openkeri::Result<()> {
    // The chain as issued.
    let s = story()?;
    let (report, _) = check(
        &[&s.college, &s.employer],
        &[&s.degree, &s.position],
        &s.position,
    );
    show("as issued", &report);

    // The verifier is not handed the degree.
    let (report, _) = check(&[&s.college, &s.employer], &[&s.position], &s.position);
    show("the degree is not handed over", &report);

    // The college revokes the degree.
    let mut s = story()?;
    let rev = tel::revoke(
        s.degree.said(),
        &s.college.registry,
        &s.degree_issuance,
        LATER,
    )?;
    s.college.anchor(rev, 1)?;
    let (report, _) = check(
        &[&s.college, &s.employer],
        &[&s.degree, &s.position],
        &s.position,
    );
    show("the degree is revoked", &report);

    // The college signs a second event at sequence number 1: a fork.
    let mut s = story()?;
    let first = s.college.messages[0].event.said().to_string();
    let other = interact(&s.college.pre, 1, &first, vec![json!({ "d": first })])?;
    s.college.publish(&other);
    let (report, _) = check(
        &[&s.college, &s.employer],
        &[&s.degree, &s.position],
        &s.position,
    );
    show("the college's log forks", &report);

    // The college rotates. A thief with the old key then issues a degree.
    let mut s = story()?;
    let rot = rotate(&Rotation {
        pre: s.college.pre.clone(),
        sn: s.college.sn + 1,
        prior: s.college.prior.clone(),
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
    })?;
    s.college.key = 1;
    s.college.publish(&rot);
    s.college.sn += 1;
    s.college.prior = rot.said().to_string();
    let (report, _) = check(
        &[&s.college, &s.employer],
        &[&s.degree, &s.position],
        &s.position,
    );
    show("the college rotates", &report);
    println!(
        "  keys      at issuance and now differ: {}",
        report.edges[0]
            .1
            .as_ref()
            .is_some_and(|r| r.keys_at_issuance != r.keys_now)
    );
    s.college.key = 0;
    let (forged, _) = s
        .college
        .issue(json!({ "degree": "PhD Mathematics" }), None)?;
    let (report, refused) = check(&[&s.college, &s.employer], &[&forged], &forged);
    show("a degree issued with the old key", &report);
    for reason in refused {
        println!("  refused   {reason}");
    }

    // An edge can state an operator. NOT holds when the far credential does not.
    let mut s = story()?;
    let rev = tel::revoke(
        s.degree.said(),
        &s.college.registry,
        &s.degree_issuance,
        LATER,
    )?;
    s.college.anchor(rev, 1)?;
    let edges = json!({ "d": "", "degree": { "n": s.degree.said(), "o": "NOT" } });
    let (notice, _) = s
        .employer
        .issue(json!({ "notice": "degree withdrawn" }), Some(edges))?;
    let (report, _) = check(&[&s.college, &s.employer], &[&s.degree, &notice], &notice);
    show("an edge with NOT, to the revoked degree", &report);
    Ok(())
}
