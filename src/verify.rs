//! Verification of a credential against what a verifier holds: key event
//! logs, registries and the credentials its edges name. The report says what
//! holds and lists, in words, each thing that does not.

use crate::acdc::{Credential, Edge};
use crate::cesr::IndexedSignature;
use crate::kel::{Kel, Log};
use crate::keys;
use crate::tel::{Registries, Status};

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub said: String,
    pub issuer: String,
    pub status: Status,
    /// The issuer's signing keys at the event that anchored the issuance.
    pub keys_at_issuance: Vec<String>,
    /// The issuer's signing keys now. They differ from the keys at issuance after a rotation.
    pub keys_now: Vec<String>,
    /// Whether the issuer's key event log holds a fork.
    pub issuer_duplicitous: bool,
    /// Each edge, with the report on the credential it names where that credential was found.
    pub edges: Vec<(Edge, Option<Report>)>,
    pub problems: Vec<String>,
    /// No problem here or in any credential an edge names.
    pub ok: bool,
}

/// The edges are followed no deeper than this, which also ends a cycle.
const MAX_DEPTH: usize = 16;

/// Checks `credential`: its issuer's log is held and has no fork, its registry belongs to that issuer and
/// shows it issued and not revoked, and the same holds for every credential its edges name. `resolve`
/// gives the credential with a digest, where the verifier holds it.
pub fn credential(
    credential: &Credential,
    log: &Log,
    registries: &Registries,
    resolve: &dyn Fn(&str) -> Option<Credential>,
) -> Report {
    check(credential, log, registries, resolve, 0)
}

fn check(
    credential: &Credential,
    log: &Log,
    registries: &Registries,
    resolve: &dyn Fn(&str) -> Option<Credential>,
    depth: usize,
) -> Report {
    let issuer = credential.issuer().to_string();
    let mut problems = Vec::new();
    let kel = log.kel(&issuer);
    if kel.is_none() {
        problems.push(format!(
            "The key event log of the issuer {issuer} is not held."
        ));
    }
    let issuer_duplicitous = kel.is_some_and(Kel::is_duplicitous);
    if issuer_duplicitous {
        problems.push(
            "The issuer's key event log holds two different events at one sequence number."
                .to_string(),
        );
    }
    let status = match credential.registry() {
        None => {
            problems.push(
                "The credential names no registry, so nothing shows that it was issued."
                    .to_string(),
            );
            Status::NotIssued
        }
        Some(id) => {
            match registries.registry(id) {
                None => problems.push(format!("The registry {id} is not held.")),
                Some(r) if r.issuer != issuer => {
                    problems.push("The registry belongs to another issuer.".to_string())
                }
                Some(_) => {}
            }
            registries.status(id, credential.said())
        }
    };
    let issued_at = match &status {
        Status::NotIssued => {
            problems.push("The registry does not show the credential as issued.".to_string());
            None
        }
        Status::Issued { anchored_at } => Some(*anchored_at),
        Status::Revoked { issued_at, .. } => {
            problems.push("The credential is revoked.".to_string());
            Some(*issued_at)
        }
    };
    let keys_of = |sn: Option<u128>| {
        sn.and_then(|sn| kel?.state_at(sn))
            .map(|s| s.keys.clone())
            .unwrap_or_default()
    };
    let keys_at_issuance = keys_of(issued_at);
    let keys_now = kel
        .and_then(Kel::state)
        .map(|s| s.keys.clone())
        .unwrap_or_default();

    let mut edges = Vec::new();
    problems.extend(credential.unread_edges());
    for edge in credential.edges() {
        let report = match resolve(&edge.said) {
            _ if depth >= MAX_DEPTH => {
                problems.push(format!(
                    "The chain of credentials is deeper than {MAX_DEPTH}."
                ));
                None
            }
            None => {
                problems.push(format!(
                    "The credential that the edge '{}' names is not held.",
                    edge.name
                ));
                None
            }
            // The caller finds the credential; this checks that it is the one the edge names.
            Some(target) if target.said() != edge.said => {
                problems.push(format!(
                    "The credential handed over for the edge '{}' is not the one the edge names.",
                    edge.name
                ));
                None
            }
            Some(target) => {
                problems.extend(issuer_rule(&edge, &issuer, &target, log));
                if edge.schema.as_deref().is_some_and(|s| s != target.schema()) {
                    problems.push(format!(
                        "The credential that the edge '{}' names has another schema.",
                        edge.name
                    ));
                }
                Some(check(&target, log, registries, resolve, depth + 1))
            }
        };
        if report.as_ref().is_some_and(|r| !r.ok) {
            problems.push(format!(
                "The credential that the edge '{}' names does not verify.",
                edge.name
            ));
        }
        edges.push((edge, report));
    }
    let ok = problems.is_empty();
    Report {
        said: credential.said().to_string(),
        issuer,
        status,
        keys_at_issuance,
        keys_now,
        issuer_duplicitous,
        edges,
        problems,
        ok,
    }
}

/// The rule an edge places on who may issue the credential that carries it, given the credential it
/// names. With no rule stated, the issuer must be the far credential's recipient where it has one.
fn issuer_rule(edge: &Edge, issuer: &str, far: &Credential, log: &Log) -> Option<String> {
    let other = |name: &str| !matches!(name, "I2I" | "NI2I" | "DI2I");
    if let Some(operator) = edge.operators.iter().find(|o| other(o)) {
        return Some(format!(
            "The edge '{}' states the operator '{operator}', which this crate does not apply.",
            edge.name
        ));
    }
    let stated = edge.operators.first().map(String::as_str);
    let rule = match (stated, far.recipient()) {
        (Some(rule), _) => rule,
        (None, Some(_)) => "I2I",
        (None, None) => "NI2I",
    };
    if rule == "NI2I" {
        return None;
    }
    let Some(recipient) = far.recipient() else {
        return Some(format!(
            "The edge '{}' requires its issuer to be the recipient of the credential it names, and that credential names no recipient.",
            edge.name
        ));
    };
    // Under the delegated form, an identifier the recipient delegated, at any depth, also holds.
    let mut holder = Some(issuer.to_string());
    let mut depth = 0;
    while let Some(id) = holder {
        if id == recipient {
            return None;
        }
        if rule != "DI2I" || depth >= MAX_DEPTH {
            break;
        }
        depth += 1;
        holder = log
            .kel(&id)
            .and_then(Kel::state)
            .and_then(|s| s.delegator.clone());
    }
    Some(format!(
        "The credential that the edge '{}' names was issued to another identifier, not to the issuer of this one.",
        edge.name
    ))
}

/// Whether `signatures` over `message` meet the signing threshold of the identifier's keys as of the
/// event at `sn`: the keys current at that point, whatever the keys are now.
pub fn signed_at(kel: &Kel, sn: u128, message: &[u8], signatures: &[IndexedSignature]) -> bool {
    let Some(state) = kel.state_at(sn) else {
        return false;
    };
    let mut signed = Vec::new();
    for signature in signatures {
        match state
            .keys
            .get(signature.index as usize)
            .map(|key| keys::verify(key, message, &signature.raw))
        {
            Some(Ok(true)) => signed.push(signature.index),
            _ => return false,
        }
    }
    state.threshold.satisfied_by(&signed)
}
