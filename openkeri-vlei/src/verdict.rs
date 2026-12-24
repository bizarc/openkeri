//! The answer: whether a credential is a valid vLEI, with the evidence.

use openkeri::verify::Report;
use serde_json::{json, Value};

use crate::kind::Kind;
use crate::rule::{Check, Outcome, Rule};

/// One credential of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub kind: Kind,
    pub credential: String,
    pub issuer: String,
    pub holder: Option<String>,
}

/// What a valid vLEI says. It leaves out the person's name, which the credential holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub kind: Kind,
    /// The LEI of the legal entity, or, in a QVI credential, of the QVI.
    pub lei: String,
    pub role: Option<String>,
    /// The identifier the credential is issued to. Who presents the credential must show control
    /// of it: this crate does not ask.
    pub holder: String,
    /// The identifier of the QVI in the chain.
    pub qvi: String,
    /// GLEIF's external identifier that issued the QVI's credential, and the root above it.
    pub external: String,
    pub root: String,
}

/// A revocation in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub credential: String,
    /// The date and time the revocation states. Its issuer wrote it.
    pub dated: Option<String>,
}

/// Whether a credential is a valid vLEI under a policy, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// Every rule holds, but for those the policy asks only to have reported.
    pub ok: bool,
    /// The digest of the credential asked about.
    pub credential: String,
    /// What the vLEI says, where it is valid. Where it is not, nothing it says is to be used.
    pub facts: Option<Facts>,
    /// The credentials of the chain that were found, from the QVI's down to the one asked about.
    pub chain: Vec<Link>,
    /// Every rule held against each credential, from the top of the chain down.
    pub checks: Vec<Check>,
    /// The revoked credentials of the chain.
    pub revoked: Vec<Revocation>,
    /// The earliest time a registry of the chain was last asked for, where all are known. A later
    /// revocation does not show.
    pub state_as_of: Option<String>,
    /// What was not checked, in words.
    pub unchecked: Vec<String>,
    /// openkeri's own report on the credential. Its words may quote the credential, a person's
    /// name included.
    pub report: Report,
}

impl Verdict {
    /// The rule that failed first, from the top of the chain down: the cause, where others
    /// failed or were not reached because of it.
    pub fn first_failure(&self) -> Option<&Check> {
        self.checks.iter().find(|c| c.outcome == Outcome::Failed)
    }

    /// The rules that failed, each once.
    pub fn failed(&self) -> Vec<Rule> {
        self.with(Outcome::Failed)
    }

    /// The key rules that do not hold and that the policy asks only to have reported, each once.
    pub fn reported(&self) -> Vec<Rule> {
        self.with(Outcome::Reported)
    }

    fn with(&self, outcome: Outcome) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self
            .checks
            .iter()
            .filter(|c| c.outcome == outcome)
            .map(|c| c.rule)
            .collect();
        rules.sort();
        rules.dedup();
        rules
    }

    /// The verdict as JSON, without openkeri's report: it holds no person's name.
    pub fn to_json(&self) -> Value {
        let check = |c: &Check| {
            json!({
                "rule": c.rule.id(),
                "asks": c.rule.asks(),
                "source": c.rule.source(),
                "credential": c.credential,
                "outcome": c.outcome.name(),
                "detail": c.detail,
            })
        };
        json!({
            "ok": self.ok,
            "credential": self.credential,
            "facts": self.facts.as_ref().map(|f| json!({
                "type": f.kind.name(),
                "lei": f.lei,
                "role": f.role,
                "holder": f.holder,
                "qvi": f.qvi,
                "external": f.external,
                "root": f.root,
            })),
            "first_failure": self.first_failure().map(check),
            "chain": self.chain.iter().map(|l| json!({
                "type": l.kind.name(),
                "credential": l.credential,
                "issuer": l.issuer,
                "holder": l.holder,
            })).collect::<Vec<_>>(),
            "checks": self.checks.iter().map(check).collect::<Vec<_>>(),
            "revoked": self.revoked.iter().map(|r| json!({
                "credential": r.credential,
                "dated": r.dated,
            })).collect::<Vec<_>>(),
            "state_as_of": self.state_as_of,
            "unchecked": self.unchecked,
        })
    }
}
