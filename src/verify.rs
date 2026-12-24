//! Verification of a credential against what a verifier holds: key event
//! logs, registries and the credentials its edges name. The report says what
//! holds and lists, in words, each thing that does not.

use serde_json::Value;

use crate::acdc::{Credential, Edge, EdgeGroup, EdgeNode};
use crate::cesr::{self, IndexedSignature};
use crate::error::Result;
use crate::kel::{Kel, Log};
use crate::keys;
use crate::registry::{self, State};
use crate::schema;
use crate::seal::Seal;
use crate::tel::{Registries, Status};

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub said: String,
    pub issuer: String,
    pub status: Status,
    /// The state as the registry words it, for a registry of the specification.
    pub state: Option<String>,
    /// The issuer's signing keys at the event that anchored the issuance.
    pub keys_at_issuance: Vec<String>,
    /// The issuer's signing keys now. They differ from the keys at issuance after a rotation.
    pub keys_now: Vec<String>,
    /// Whether the issuer's key event log holds a fork.
    pub issuer_duplicitous: bool,
    /// The delegators up the issuer's chain, from its own delegator to the root, whose key event
    /// logs hold a fork. Empty where the issuer is not delegated, or no delegator holds one.
    pub duplicitous_delegators: Vec<String>,
    /// Each edge, with the report on the credential it names where that credential was found.
    pub edges: Vec<(Edge, Option<Report>)>,
    pub problems: Vec<String>,
    /// What does not hold and does not count against the credential: a member of an edge group
    /// whose operator lets it fail.
    pub notes: Vec<String>,
    /// The registry the credential names, where it names one.
    pub registry: Option<String>,
    /// When the state of that registry was last asked for, where the caller said
    /// ([`Policy::asked`]). A revocation made since then does not show.
    pub asked_at: Option<String>,
    /// The trusted issuer that the authority for this credential comes from, where the caller
    /// named the issuers it trusts ([`Policy::trusted`]) and the credential leads back to one.
    pub trusted: Option<String>,
    /// What was not checked, in words, since the caller did not give what the check needs. It does
    /// not count against `ok`: the report on the credential asked about lists it for the whole
    /// chain, and a report under an edge for its own credential.
    pub unchecked: Vec<String>,
    /// No problem here or in any credential an edge needs. It says that the chain holds, and not
    /// whose chain it is: see `trusted` and `unchecked`.
    pub ok: bool,
}

impl Report {
    /// The earliest time at which the state of a registry in the chain was last asked for: what
    /// the report says of revocation is no newer than that. Nothing where the time is not known
    /// for one of them, or no credential of the chain names a registry.
    pub fn state_as_of(&self) -> Option<&str> {
        let mut times = Vec::new();
        self.times(&mut times)?;
        times
            .into_iter()
            .min_by_key(|(instant, _)| *instant)
            .map(|(_, text)| text)
    }

    fn times<'a>(&'a self, times: &mut Vec<(i128, &'a str)>) -> Option<()> {
        if self.registry.is_some() {
            let at = self.asked_at.as_deref()?;
            times.push((cesr::instant(at).ok()?, at));
        }
        self.edges
            .iter()
            .filter_map(|(_, report)| report.as_ref())
            .try_for_each(|report| report.times(times))
    }

    /// Adds what was not checked below this credential, each thing once.
    fn gather(&self, into: &mut Vec<String>) {
        for what in &self.unchecked {
            if !into.contains(what) {
                into.push(what.clone());
            }
        }
        for (_, report) in &self.edges {
            if let Some(report) = report {
                report.gather(into);
            }
        }
    }
}

/// Gives the schema with a digest, where the verifier holds it.
pub type Schemas<'a> = &'a dyn Fn(&str) -> Option<Value>;

/// What a verifier holds.
pub struct Held<'a> {
    pub log: &'a Log,
    /// Registries of keripy's version 1 (`vcp`, `iss`, `rev`).
    pub registries: &'a Registries,
    /// Registries of the specification (`rip`, `upd`, `bup`).
    pub states: &'a registry::Registries,
    /// The credential with a digest, where the verifier holds it.
    pub credentials: &'a dyn Fn(&str) -> Option<Credential>,
    /// The schema with a digest, where the verifier holds it. Without this, no credential is
    /// validated against its schema.
    pub schemas: Option<Schemas<'a>>,
}

/// Looks up when the registry with an identifier was last asked for.
pub type Asked<'a> = &'a dyn Fn(&str) -> Option<String>;

/// What a verifier asks of a credential beyond that its chain holds. The logs and the registries
/// cannot answer either question, since anyone can make a whole chain of their own, and a copy of
/// a registry does not say that it is an old one. What is left out is listed in
/// [`Report::unchecked`].
#[derive(Default, Clone, Copy)]
pub struct Policy<'a> {
    /// The identifiers whose own credentials the verifier trusts, such as the one that issues
    /// the first credential of an ecosystem's chains. With these, a credential that does not lead
    /// back to one of them is not valid, and an empty list trusts no one.
    ///
    /// A credential leads back to a trusted issuer that issued it, or through edges that give its
    /// issuer authority (`I2I` and `DI2I`, also where neither is stated and the far credential has a
    /// recipient). An `NI2I` edge gives none, since anyone may point at another's credential.
    /// Each edge that counts must itself lead back to a trusted issuer, so that a chain
    /// cannot mix a trusted credential with one its holder made up; in an `OR` group one member
    /// that does is enough.
    ///
    /// A delegator vouches for the keys of the identifiers it delegates, and not for what they
    /// issue: to trust a delegated issuer, name it. Whether an issuer with authority may issue
    /// this kind of credential is for the schemas and the ecosystem's rules to say.
    pub trusted: Option<&'a [String]>,
    /// When the state of the registry with an identifier was last asked for, from its issuer or
    /// from a service that follows it: a date and time as KERI writes them.
    pub asked: Option<Asked<'a>>,
}

/// The edges are followed no deeper than this.
const MAX_DEPTH: usize = 16;

/// The edges are followed to no more than this many credentials in all, each counted once for
/// each path that reaches it. Edges that fan out and meet again reach the credentials below them
/// by more paths at each level: a chain 14 deep in which each of 3 credentials names all 3 below
/// it has 3^13 paths to its bottom.
pub const MAX_CREDENTIALS: usize = 1024;

/// A walk down the edges: the credentials on the path to where it is, and how many credentials
/// it has reached in all. `policy` is what the verifier asks of each.
#[derive(Default)]
struct Walk<'a> {
    trail: Vec<String>,
    reached: usize,
    policy: Policy<'a>,
}

/// Checks `credential`: its issuer's log is held and has no fork, nor has the log of any delegator up the
/// issuer's chain, its registry belongs to that issuer and
/// shows it issued and not revoked, and the same holds for every credential its edges name. `resolve`
/// gives the credential with a digest, where the verifier holds it. No schema is run and no
/// registry of the specification is held: `credential_with` takes both.
pub fn credential(
    credential: &Credential,
    log: &Log,
    registries: &Registries,
    resolve: &dyn Fn(&str) -> Option<Credential>,
) -> Report {
    let states = registry::Registries::new();
    credential_with(
        credential,
        &Held {
            log,
            registries,
            states: &states,
            credentials: resolve,
            schemas: None,
        },
    )
}

/// Checks `credential` against everything in `held`:
///
/// - the issuer's key event log is held and has no fork;
/// - where the issuer is delegated, no log of a delegator up its chain has a fork;
/// - the credential is issued and not revoked: by the registry it names, of either kind, which
///   must belong to the issuer, or, where it names none, by a seal of its digest in the
///   issuer's log;
/// - where `held.schemas` is given, the credential validates against its schema;
/// - the edge section holds: each edge by its operators, each group by its own, down the chain.
///
/// It names no trusted issuer, and the report says so: see [`credential_under`].
pub fn credential_with(credential: &Credential, held: &Held) -> Report {
    credential_under(credential, held, &Policy::default())
}

/// Checks `credential` as `credential_with` does, and that it leads back to an issuer the
/// verifier trusts, where `policy` names any. Everything `policy` leaves out is listed in the
/// report's `unchecked`.
pub fn credential_under(credential: &Credential, held: &Held, policy: &Policy) -> Report {
    let mut walk = Walk {
        policy: *policy,
        ..Walk::default()
    };
    let mut report = check(credential, held, &mut walk);
    let mut unchecked = Vec::new();
    match policy.trusted {
        None => unchecked.push(
            "No trusted root was checked: the report does not say whose chain this is.".to_string(),
        ),
        Some(_) if report.trusted.is_none() => {
            report
                .problems
                .push("The credential does not lead back to a trusted issuer.".to_string());
            report.ok = false;
        }
        Some(_) => {}
    }
    report.gather(&mut unchecked);
    report.unchecked = unchecked;
    report
}

/// Where the authority behind an edge, or a group of them, comes from.
#[derive(Clone)]
enum Lead {
    /// From this trusted issuer.
    Authority(String),
    /// It gives none and needs none: a reference to a credential that is trusted itself, or an
    /// edge that holds because a credential does not.
    Neutral,
    /// It rests on a credential that leads back to no trusted issuer.
    Untrusted,
}

/// What one member of the edge section came to.
struct Outcome {
    valid: bool,
    lead: Lead,
    problems: Vec<String>,
    notes: Vec<String>,
}

impl Outcome {
    fn failed(problem: String) -> Self {
        Self {
            valid: false,
            lead: Lead::Untrusted,
            problems: vec![problem],
            notes: vec![],
        }
    }
}

fn status_of(
    credential: &Credential,
    issuer: &str,
    held: &Held,
    problems: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Result<(Status, Option<String>)> {
    let unissued = "The registry does not show the credential as issued.";
    let Some(id) = credential.registry() else {
        let sealed = match (Seal::digest(credential.said()), held.log.read(issuer)?) {
            (Ok(seal), Some(kel)) => kel.find_seal(&seal)?,
            _ => None,
        };
        return Ok(match sealed {
            Some(anchored_at) => (Status::Issued { anchored_at }, None),
            None => {
                problems.push(
                    "The credential names no registry, and the issuer's key event log holds no seal of its digest, so nothing shows that it was issued."
                        .to_string(),
                );
                (Status::NotIssued, None)
            }
        });
    };
    if let Some(found) = held.registries.registry(id)? {
        if found.issuer != issuer {
            problems.push("The registry belongs to another issuer.".to_string());
        }
        let status = held.registries.status(id, credential.said())?;
        match &status {
            Status::NotIssued => problems.push(unissued.to_string()),
            Status::Revoked { .. } => problems.push("The credential is revoked.".to_string()),
            Status::Issued { .. } => {}
        }
        return Ok((status, None));
    }
    let Some(found) = held.states.registry(id)? else {
        problems.push(format!("The registry {id} is not held."));
        problems.push(unissued.to_string());
        return Ok((Status::NotIssued, None));
    };
    if found.issuer != issuer {
        problems.push("The registry belongs to another issuer.".to_string());
    }
    let standing = match held.states.state(id, credential.said())? {
        State::Stated(standing) => standing,
        State::Unstated => {
            problems.push(unissued.to_string());
            return Ok((Status::NotIssued, None));
        }
        State::Hidden(_) => {
            problems.push(
                "A blinded event of the registry is not disclosed, so the state of the credential is not known."
                    .to_string(),
            );
            return Ok((Status::NotIssued, None));
        }
    };
    if let Some((bn, bd)) = standing.bound.as_ref().filter(|(_, bd)| !bd.is_empty()) {
        let recipient = match credential.recipient() {
            Some(recipient) => held.log.read(recipient)?,
            None => None,
        };
        match recipient {
            None => notes.push(
                "The registry update is bound to a key event of the recipient, whose log is not held."
                    .to_string(),
            ),
            Some(kel) if kel.event_at(*bn)?.is_some_and(|e| e.said() == bd) => {}
            Some(_) => problems.push(
                "The registry update is bound to a key event that the recipient's log does not hold at that number."
                    .to_string(),
            ),
        }
    }
    let status = match standing.state.as_str() {
        "issued" => Status::Issued {
            anchored_at: standing.anchored_at,
        },
        "revoked" => {
            problems.push("The credential is revoked.".to_string());
            Status::Revoked {
                issued_at: standing.first_anchored_at,
                revoked_at: standing.anchored_at,
            }
        }
        other => {
            problems.push(format!(
                "The registry states '{other}' for the credential, which is not 'issued'."
            ));
            Status::NotIssued
        }
    };
    Ok((status, Some(standing.state)))
}

/// The failures of a credential against the schema with this digest, in words.
fn against_schema(credential: &Credential, said: &str, held: &Held) -> Vec<String> {
    let Some(schemas) = held.schemas else {
        return vec![];
    };
    let inline = match credential.sad.get("s") {
        Some(Value::Object(block)) if credential.schema() == said => Some(block.clone()),
        _ => None,
    };
    let found = inline.or_else(|| match schemas(said) {
        Some(Value::Object(block)) => Some(block),
        _ => None,
    });
    let Some(found) = found else {
        return vec![format!(
            "The schema {said} is not held, so the credential is not validated against it."
        )];
    };
    if schema::said(&found).ok() != Some(said) {
        return vec![format!(
            "The schema handed over for {said} is another schema."
        )];
    }
    let instance = Value::Object(credential.sad.clone());
    match schema::validate_value(&found, &instance, schemas) {
        Ok(failures) => failures
            .into_iter()
            .map(|f| format!("The credential does not validate against the schema {said}: {f}."))
            .collect(),
        Err(e) => vec![format!(
            "The credential is not validated against the schema {said}: {e}."
        )],
    }
}

/// The delegators of `pre`, from its own to the root, whose logs hold a fork. The walk ends at
/// an identifier that is not delegated, or whose log is not held, and visits each once.
fn duplicitous_delegators(log: &Log, pre: &str) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut seen = vec![pre.to_string()];
    let mut at = log.latest(pre)?.and_then(|s| s.delegator);
    while let Some(delegator) = at.take() {
        if seen.contains(&delegator) {
            break;
        }
        let Some(kel) = log.read(&delegator)? else {
            break;
        };
        if kel.is_duplicitous() {
            found.push(delegator.clone());
        }
        at = kel.state().and_then(|s| s.delegator.clone());
        seen.push(delegator);
    }
    Ok(found)
}

/// What a report says where a store does not give what it holds. The credential is then not
/// valid, whatever else is found: nothing here can be told from what is missing.
fn unread(error: crate::Error) -> String {
    format!("What is held could not be read, so the credential is not verified: {error}.")
}

fn check(credential: &Credential, held: &Held, walk: &mut Walk) -> Report {
    let issuer = credential.issuer().to_string();
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    let kel = held.log.read(&issuer).unwrap_or_else(|e| {
        problems.push(unread(e));
        None
    });
    if kel.is_none() {
        problems.push(format!(
            "The key event log of the issuer {issuer} is not held."
        ));
    }
    let issuer_duplicitous = kel.as_ref().is_some_and(|k| k.is_duplicitous());
    if issuer_duplicitous {
        problems.push(
            "The issuer's key event log holds two different events at one sequence number."
                .to_string(),
        );
    }
    // A delegate's authority holds only as far as its delegator's: "Control authority for the
    // delegated identifier ... requires verification of a given delegated establishment event,
    // which in turn requires verification of the delegating identifier's establishment event."
    let duplicitous_delegators = duplicitous_delegators(held.log, &issuer).unwrap_or_else(|e| {
        problems.push(unread(e));
        Vec::new()
    });
    for delegator in &duplicitous_delegators {
        problems.push(format!(
            "The key event log of {delegator}, a delegator in the issuer's chain, holds two different events at one sequence number."
        ));
    }
    let (status, state) = status_of(credential, &issuer, held, &mut problems, &mut notes)
        .unwrap_or_else(|e| {
            problems.push(unread(e));
            (Status::NotIssued, None)
        });
    let issued_at = match &status {
        Status::NotIssued => None,
        Status::Issued { anchored_at } => Some(*anchored_at),
        Status::Revoked { issued_at, .. } => Some(*issued_at),
    };
    let keys_at_issuance = match (&kel, issued_at) {
        (Some(kel), Some(sn)) => match kel.state_at(sn) {
            Ok(state) => state.map(|s| s.keys.clone()).unwrap_or_default(),
            Err(e) => {
                problems.push(unread(e));
                Vec::new()
            }
        },
        _ => Vec::new(),
    };
    let keys_now = kel
        .as_ref()
        .and_then(|k| k.state().cloned())
        .map(|s| s.keys.clone())
        .unwrap_or_default();
    problems.extend(against_schema(credential, credential.schema(), held));

    let mut unchecked = Vec::new();
    if held.schemas.is_none() {
        unchecked.push(format!(
            "The credential {} was not validated against its schema: no schemas were given.",
            credential.said()
        ));
    }
    let registry = credential.registry().map(str::to_string);
    let mut asked_at = None;
    if let Some(id) = &registry {
        asked_at = walk.policy.asked.and_then(|asked| asked(id));
        match asked_at.as_deref().map(cesr::instant) {
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                problems.push(format!(
                    "The time the registry {id} was last asked for cannot be read: {e}."
                ));
                asked_at = None;
            }
            None => unchecked.push(format!(
                "When the registry {id} was last asked for is not known: a later revocation would not show."
            )),
        }
    }

    let mut trusted = walk
        .policy
        .trusted
        .and_then(|trusted| trusted.iter().find(|t| **t == issuer))
        .cloned();
    let mut edges = Vec::new();
    problems.extend(credential.unread_edges());
    if let Ok(Some(section)) = credential.edge_group() {
        walk.trail.push(credential.said().to_string());
        let outcome = group(&section, &issuer, held, walk, &mut edges);
        walk.trail.pop();
        if outcome.valid {
            notes.extend(outcome.problems);
            if let (None, Lead::Authority(root)) = (&trusted, outcome.lead) {
                trusted = Some(root);
            }
        } else {
            problems.extend(outcome.problems);
        }
        notes.extend(outcome.notes);
    }
    let ok = problems.is_empty();
    Report {
        said: credential.said().to_string(),
        issuer,
        status,
        state,
        keys_at_issuance,
        keys_now,
        issuer_duplicitous,
        duplicitous_delegators,
        edges,
        problems,
        notes,
        registry,
        asked_at,
        trusted,
        unchecked,
        ok,
    }
}

/// A group of edges: each member, then the group's operator over whether each holds. `AVG` and
/// `WAVG` average a property that the schema or the governance framework names (see
/// `EdgeGroup::average`); for whether the group holds they ask what `AND` asks.
fn group(
    section: &EdgeGroup,
    issuer: &str,
    held: &Held,
    walk: &mut Walk,
    reports: &mut Vec<(Edge, Option<Report>)>,
) -> Outcome {
    let name = if section.name.is_empty() {
        "The edge section".to_string()
    } else {
        format!("The edge group '{}'", section.name)
    };
    let outcomes: Vec<Outcome> = section
        .members
        .iter()
        .map(|member| match member {
            EdgeNode::Edge(e) => edge(e, issuer, held, walk, reports),
            EdgeNode::Group(g) => group(g, issuer, held, walk, reports),
            EdgeNode::Compact { name, said } => match (held.credentials)(said) {
                Some(found) if found.said() == said => {
                    let short = Edge {
                        name: name.clone(),
                        said: said.clone(),
                        schema: None,
                        operators: vec![],
                        weight: None,
                        block: None,
                        properties: Default::default(),
                    };
                    edge(&short, issuer, held, walk, reports)
                }
                _ => Outcome::failed(format!(
                    "The edge '{name}' is given by one digest, and no credential with that digest is held: it is an edge that is not disclosed, or it names a credential that is not held."
                )),
            },
        })
        .collect();
    let holding = outcomes.iter().filter(|o| o.valid).count();
    let all = holding == outcomes.len();
    let (valid, why) = match section.operator.as_str() {
        "OR" => (
            holding > 0,
            format!("{name} states OR, and none of its members holds."),
        ),
        "NAND" => (
            !all,
            format!("{name} states NAND, and every one of its members holds."),
        ),
        "NOR" => (
            holding == 0,
            format!("{name} states NOR, and one of its members holds."),
        ),
        _ => (all, String::new()),
    };
    let lead = lead_of(&section.operator, &outcomes);
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    for outcome in outcomes {
        notes.extend(outcome.notes);
        // A member that fails counts against the group only under an operator that needs it.
        if valid || matches!(section.operator.as_str(), "NAND" | "NOR") {
            notes.extend(outcome.problems);
        } else {
            problems.extend(outcome.problems);
        }
    }
    if !valid && !why.is_empty() {
        problems.insert(0, why);
    }
    Outcome {
        valid,
        lead,
        problems,
        notes,
    }
}

/// Where the authority behind a group that holds comes from. A group that holds because a member
/// does not gives none. Of a group that needs one member, one that is trusted is enough; of any
/// other, each must be.
fn lead_of(operator: &str, members: &[Outcome]) -> Lead {
    if matches!(operator, "NAND" | "NOR") {
        return Lead::Neutral;
    }
    let holding = || members.iter().filter(|o| o.valid).map(|o| &o.lead);
    let untrusted = holding().any(|lead| matches!(lead, Lead::Untrusted));
    let neutral = holding().any(|lead| matches!(lead, Lead::Neutral));
    if untrusted && operator != "OR" {
        return Lead::Untrusted;
    }
    match holding().find(|lead| matches!(lead, Lead::Authority(_))) {
        Some(authority) => authority.clone(),
        None if untrusted && !neutral => Lead::Untrusted,
        None => Lead::Neutral,
    }
}

fn edge(
    edge: &Edge,
    issuer: &str,
    held: &Held,
    walk: &mut Walk,
    reports: &mut Vec<(Edge, Option<Report>)>,
) -> Outcome {
    let name = &edge.name;
    let fail = |reports: &mut Vec<(Edge, Option<Report>)>, problem: String| {
        reports.push((edge.clone(), None));
        Outcome::failed(problem)
    };
    if walk.trail.contains(&edge.said) {
        return fail(
            reports,
            format!(
                "The edge '{name}' leads back to a credential the chain already passed, and a chain of credentials has no cycle."
            ),
        );
    }
    if walk.trail.len() > MAX_DEPTH {
        return fail(
            reports,
            format!("The chain of credentials is deeper than {MAX_DEPTH}."),
        );
    }
    walk.reached += 1;
    if walk.reached > MAX_CREDENTIALS {
        return fail(
            reports,
            format!(
                "The edges lead to more than {MAX_CREDENTIALS} credentials, each counted once for each path that reaches it."
            ),
        );
    }
    let target = match (held.credentials)(&edge.said) {
        None => {
            return fail(
                reports,
                format!("The credential that the edge '{name}' names is not held."),
            )
        }
        // The caller finds the credential; this checks that it is the one the edge names.
        Some(target) if target.said() != edge.said => {
            return fail(
                reports,
                format!(
                "The credential handed over for the edge '{name}' is not the one the edge names."
            ),
            )
        }
        Some(target) => target,
    };
    let mut problems: Vec<String> = issuer_rule(edge, issuer, &target, held.log)
        .into_iter()
        .collect();
    // An edge that states a schema holds the far credential to it, beside the far one's own.
    if let Some(stated) = edge.schema.as_deref().filter(|s| *s != target.schema()) {
        if held.schemas.is_some() {
            problems.extend(against_schema(&target, stated, held));
        } else {
            problems.push(format!(
                "The credential that the edge '{name}' names has another schema."
            ));
        }
    }
    let report = check(&target, held, walk);
    let inverted = edge.operators.iter().any(|o| o == "NOT");
    match (report.ok, inverted) {
        (false, false) => problems.push(format!(
            "The credential that the edge '{name}' names does not verify."
        )),
        (true, true) => problems.push(format!(
            "The edge '{name}' states NOT, and the credential it names verifies."
        )),
        _ => {}
    }
    let lead = match &report.trusted {
        _ if inverted => Lead::Neutral,
        None => Lead::Untrusted,
        Some(_) if rule_of(edge, &target) == "NI2I" => Lead::Neutral,
        Some(root) => Lead::Authority(root.clone()),
    };
    reports.push((edge.clone(), Some(report)));
    Outcome {
        valid: problems.is_empty(),
        lead,
        problems,
        notes: vec![],
    }
}

/// The rule an edge places on who may issue the credential that carries it, given the credential it
/// names. Of `I2I`, `NI2I` and `DI2I` the one stated last applies. With none stated, the issuer
/// must be the far credential's recipient where it has one.
fn rule_of<'a>(edge: &'a Edge, far: &Credential) -> &'a str {
    let stated = edge
        .operators
        .iter()
        .rev()
        .map(String::as_str)
        .find(|o| matches!(*o, "I2I" | "NI2I" | "DI2I"));
    match (stated, far.recipient()) {
        (Some(rule), _) => rule,
        (None, Some(_)) => "I2I",
        (None, None) => "NI2I",
    }
}

/// Why the issuer of the credential that carries an edge does not meet its rule, where it does not.
fn issuer_rule(edge: &Edge, issuer: &str, far: &Credential, log: &Log) -> Option<String> {
    let rule = rule_of(edge, far);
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
        holder = match log.latest(&id) {
            Ok(state) => state.and_then(|state| state.delegator),
            Err(e) => return Some(unread(e)),
        };
    }
    Some(format!(
        "The credential that the edge '{}' names was issued to another identifier, not to the issuer of this one.",
        edge.name
    ))
}

/// Whether `signatures` over `message` meet the signing threshold of the identifier's keys as of the
/// event at `sn`: the keys current at that point, whatever the keys are now.
pub fn signed_at(
    kel: &Kel,
    sn: u128,
    message: &[u8],
    signatures: &[IndexedSignature],
) -> Result<bool> {
    let Some(state) = kel.state_at(sn)? else {
        return Ok(false);
    };
    let mut signed = Vec::new();
    for signature in signatures {
        match state
            .keys
            .get(signature.index as usize)
            .map(|key| keys::verify(key, message, &signature.raw))
        {
            Some(Ok(true)) => signed.push(signature.index),
            _ => return Ok(false),
        }
    }
    Ok(state.threshold.satisfied_by(&signed))
}
