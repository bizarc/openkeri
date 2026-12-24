//! Holds a credential, and every credential above it, to the rules.

use openkeri::acdc::Credential;
use openkeri::cesr;
use openkeri::kel::KeyState;
use openkeri::keys::{self, Algorithm};
use openkeri::registry::State;
use openkeri::schema;
use openkeri::tel::Status;
use openkeri::verify::{self, credential_under, Held, Report};
use openkeri::witness::immune;
use openkeri::Result;
use serde_json::Value;

use crate::kind::Kind;
use crate::lei::is_lei;
use crate::policy::{KeyRules, Policy, Root};
use crate::rule::{Check, Outcome, Rule};
use crate::verdict::{Facts, Link, Revocation, Verdict};

/// The digest in the rules files of GLEIF's issuing scripts. It is the digest of none of them.
const SCRIPTS_RULES: &str = "EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU";

/// One credential of the chain, with its type.
struct Found {
    kind: Kind,
    credential: Credential,
}

/// Why a rule does not hold. `Ok(())` is that it does.
type Answer = std::result::Result<(), String>;

fn unless(holds: bool, why: impl FnOnce() -> String) -> Answer {
    match holds {
        true => Ok(()),
        false => Err(why()),
    }
}

/// The checks made so far.
struct Checks {
    made: Vec<Check>,
    key_rules: KeyRules,
}

impl Checks {
    fn add(&mut self, rule: Rule, on: &Credential, answer: Answer) {
        let (outcome, detail) = match answer {
            Ok(()) => (Outcome::Held, String::new()),
            Err(why) if rule.is_key_rule() && self.key_rules == KeyRules::Reported => {
                (Outcome::Reported, why)
            }
            Err(why) => (Outcome::Failed, why),
        };
        self.push(rule, on, outcome, detail);
    }

    /// The rule cannot be decided until another one that failed holds.
    fn not_reached(&mut self, rule: Rule, on: &Credential, why: &str) {
        self.push(rule, on, Outcome::NotReached, why.into());
    }

    fn push(&mut self, rule: Rule, on: &Credential, outcome: Outcome, detail: String) {
        self.made.push(Check {
            rule,
            credential: on.said().to_string(),
            outcome,
            detail,
        });
    }

    fn any_failed(&self) -> bool {
        self.made.iter().any(|c| c.outcome == Outcome::Failed)
    }

    fn failed(&self, rule: Rule, on: &Credential) -> bool {
        self.made
            .iter()
            .any(|c| c.rule == rule && c.credential == on.said() && c.outcome == Outcome::Failed)
    }
}

/// Whether `credential` is a valid vLEI under `policy`, from what the verifier holds. The
/// credential, and each that `held` gives, is one that [`Credential::parse`] or
/// [`Credential::from_bytes`] read: they check the digests in it.
///
/// `held` gives the logs, the registries and the credentials above this one. Its schemas are not
/// used: the published ones are in this crate. `asked` says when the registry with an identifier
/// was last asked for its state, where the caller knows.
///
/// The check fails closed: a rule that nothing shows to hold has failed.
pub fn judge(
    credential: &Credential,
    held: &Held,
    policy: &Policy,
    asked: Option<verify::Asked>,
) -> Verdict {
    let published = |said: &str| Kind::of_schema(said).map(|kind| kind.published().clone());
    let held = &Held {
        log: held.log,
        registries: held.registries,
        states: held.states,
        credentials: held.credentials,
        schemas: Some(&published),
    };
    let trusted: Vec<String> = policy
        .roots
        .iter()
        .flat_map(|root| root.external.iter().cloned())
        .collect();
    let report = credential_under(
        credential,
        held,
        &verify::Policy {
            trusted: Some(&trusted),
            asked,
        },
    );
    let mut checks = Checks {
        made: Vec::new(),
        key_rules: policy.key_rules,
    };
    let mut unchecked = report.unchecked.clone();
    let mut revoked = Vec::new();
    let mut chain = Vec::new();

    if let Some(kind) = Kind::of_schema(credential.schema()) {
        let (found, broken) = climb(kind, credential, held);
        let mut above: Option<&Found> = None;
        for (place, link) in found.iter().enumerate() {
            let leaf = place + 1 == found.len();
            let judged = Judged {
                link,
                above,
                held,
                policy,
                report: report_on(&report, link.credential.said()),
            };
            judged.form(&mut checks);
            if checks.failed(Rule::Disclosed, &link.credential) {
                let hidden = "The credential is not given in full.";
                checks.not_reached(Rule::Chain, &link.credential, hidden);
                for rule in judged.on_the_chain().into_iter().chain(judged.on_itself()) {
                    checks.not_reached(rule, &link.credential, hidden);
                }
            } else {
                match (&broken, place) {
                    // The climb stopped at the topmost link found.
                    (Some(why), 0) => {
                        checks.add(Rule::Chain, &link.credential, Err(why.clone()));
                        for rule in judged.on_the_chain() {
                            checks.not_reached(
                                rule,
                                &link.credential,
                                "The chain above is not found.",
                            );
                        }
                    }
                    _ => {
                        checks.add(Rule::Chain, &link.credential, Ok(()));
                        judged.authority(&mut checks);
                    }
                }
                judged.content(&mut checks, &mut unchecked);
            }
            judged.state(&mut checks, &mut revoked);
            if leaf {
                judged.accepted(&mut checks);
            }
            judged.keys(&mut checks, &mut unchecked, leaf);
            chain.push(Link {
                kind: link.kind,
                credential: link.credential.said().to_string(),
                issuer: link.credential.issuer().to_string(),
                holder: link.credential.recipient().map(str::to_string),
            });
            above = Some(link);
        }
    } else {
        checks.add(
            Rule::Type,
            credential,
            Err(format!(
                "Its schema is {}, which is none of the six.",
                credential.schema()
            )),
        );
    }

    let ok = !checks.any_failed() && report.ok;
    let facts = ok.then(|| facts(credential, &chain, held)).flatten();
    notes(credential, policy, &chain, &mut unchecked);
    Verdict {
        ok: ok && facts.is_some(),
        credential: credential.said().to_string(),
        facts,
        chain,
        checks: checks.made,
        revoked,
        state_as_of: report.state_as_of().map(str::to_string),
        unchecked,
        report,
    }
}

/// The chain from the QVI credential down to `credential`, as far as it is found, and why it
/// stops short, where it does.
fn climb(kind: Kind, credential: &Credential, held: &Held) -> (Vec<Found>, Option<String>) {
    let mut found = vec![Found {
        kind,
        credential: credential.clone(),
    }];
    let broken = loop {
        let last = found.last().expect("it starts with one");
        match next(last, held) {
            Ok(Some(above)) => found.push(above),
            Ok(None) => break None,
            Err(why) => break Some(why),
        }
    };
    found.reverse();
    (found, broken)
}

/// The credential above one of the chain: none above a QVI credential. The types end the climb,
/// since each edge leads to a type nearer the top.
fn next(from: &Found, held: &Held) -> std::result::Result<Option<Found>, String> {
    let edges = from.credential.edges();
    let allowed = from.kind.edges();
    if allowed.is_empty() {
        return match from.credential.sad.contains_key("e") {
            true => Err("It has an edge section, and a QVI credential has none.".into()),
            false => Ok(None),
        };
    }
    let names = allowed.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        return Err(format!(
            "It has {} edges that can be read, and one is called for: {}.",
            edges.len(),
            names.join(" or ")
        ));
    };
    let Some((_, kind)) = allowed.iter().find(|(name, _)| *name == edge.name) else {
        return Err(format!("Its edge is not {}.", names.join(" or ")));
    };
    let above = (held.credentials)(&edge.said)
        .filter(|above| above.said() == edge.said)
        .ok_or_else(|| {
            format!(
                "The credential {} that its edge '{}' names is not held.",
                edge.said, edge.name
            )
        })?;
    if above.schema() != kind.schema() {
        return Err(format!(
            "Its edge '{}' names a credential that is not of the type {kind}.",
            edge.name
        ));
    }
    Ok(Some(Found {
        kind: *kind,
        credential: above,
    }))
}

/// openkeri's report on a credential of the chain, from the report on the one asked about.
fn report_on<'a>(report: &'a Report, said: &str) -> Option<&'a Report> {
    if report.said == said {
        return Some(report);
    }
    report
        .edges
        .iter()
        .filter_map(|(_, below)| below.as_ref())
        .find_map(|below| report_on(below, said))
}

/// One credential of the chain, with what it is judged from.
struct Judged<'a> {
    link: &'a Found,
    above: Option<&'a Found>,
    held: &'a Held<'a>,
    policy: &'a Policy,
    report: Option<&'a Report>,
}

fn text<'a>(credential: &'a Credential, name: &str) -> Option<&'a str> {
    credential.attributes()?.get(name)?.as_str()
}

fn is_blake3(digest: &str) -> bool {
    digest.starts_with(cesr::DIGEST) && openkeri::acdc::is_said(digest)
}

impl Judged<'_> {
    fn on(&self) -> &Credential {
        &self.link.credential
    }

    /// What the credential is made of, without the rest of the chain.
    fn form(&self, checks: &mut Checks) {
        let (kind, credential) = (self.link.kind, self.on());
        checks.add(Rule::Type, credential, Ok(()));

        let attributes = credential.attributes();
        let edges = match credential.sad.get("e") {
            None => true,
            Some(edges) => edges.is_object(),
        };
        checks.add(
            Rule::Disclosed,
            credential,
            match (attributes.is_some(), edges) {
                (true, true) => Ok(()),
                (false, _) => Err("Its attributes are not given in full.".into()),
                (_, false) => Err("Its edges are not given in full.".into()),
            },
        );
        checks.add(Rule::Schema, credential, against_schema(kind, credential));

        // A section that is missing is for the rules on disclosure and on the clauses to find.
        let label = |label: &str| match credential.sad.get(label) {
            None => true,
            Some(Value::String(digest)) => is_blake3(digest),
            Some(Value::Object(block)) => block
                .get("d")
                .and_then(Value::as_str)
                .is_some_and(is_blake3),
            Some(_) => false,
        };
        checks.add(
            Rule::Digests,
            credential,
            if !is_blake3(credential.said()) {
                Err("The credential's digest is not a Blake3-256 digest.".into())
            } else if !label("a") {
                Err("Its attributes hold no Blake3-256 digest of their own.".into())
            } else if !label("r") {
                Err("Its rules hold no Blake3-256 digest of their own.".into())
            } else if !label("e") {
                Err("Its edges hold no Blake3-256 digest of their own.".into())
            } else {
                Ok(())
            },
        );
        checks.add(Rule::Rules, credential, rules(kind, credential));
    }

    /// The rules decided against the credential above, or the root.
    fn on_the_chain(&self) -> Vec<Rule> {
        match self.link.kind {
            Kind::Qvi => vec![
                Rule::ExternalIssuer,
                Rule::RootDelegation,
                Rule::QviDelegation,
            ],
            Kind::LegalEntity => vec![Rule::Issuer],
            Kind::OorAuthorization | Kind::EcrAuthorization => {
                vec![Rule::Issuer, Rule::AuthorizationRecipient, Rule::LeiChain]
            }
            Kind::Oor | Kind::Ecr => vec![
                Rule::Issuer,
                Rule::LeiChain,
                Rule::AuthorizedHolder,
                Rule::AuthorizedName,
                Rule::AuthorizedRole,
            ],
        }
    }

    /// The rules decided by the credential's own attributes.
    fn on_itself(&self) -> Vec<Rule> {
        let mut rules = vec![Rule::Lei, Rule::Holder];
        if self.link.kind == Kind::Qvi {
            rules.push(Rule::GracePeriod);
        }
        if self.link.kind.role_field().is_some() {
            rules.push(Rule::Named);
        }
        rules
    }

    /// Who may issue the credential, and to whom.
    fn authority(&self, checks: &mut Checks) {
        let credential = self.on();
        let Some(above) = self.above else {
            return self.trust(checks);
        };
        checks.add(
            Rule::Issuer,
            credential,
            unless(
                above.credential.recipient() == Some(credential.issuer()),
                || {
                    format!(
                        "Its issuer {} is not the holder of the {} credential above.",
                        credential.issuer(),
                        above.kind
                    )
                },
            ),
        );
        if matches!(
            self.link.kind,
            Kind::OorAuthorization | Kind::EcrAuthorization
        ) {
            checks.add(
                Rule::AuthorizationRecipient,
                credential,
                unless(
                    credential.recipient() == Some(above.credential.issuer()),
                    || {
                        format!(
                            "It is not issued to {}, the QVI that issued the legal entity's credential.",
                            above.credential.issuer()
                        )
                    },
                ),
            );
        }
    }

    /// The top of the chain: the QVI credential, under a root of the policy.
    fn trust(&self, checks: &mut Checks) {
        let credential = self.on();
        let Some(root) = anchor(self.policy, credential.issuer()) else {
            checks.add(
                Rule::ExternalIssuer,
                credential,
                Err(format!(
                    "Its issuer {} is no external identifier that the policy names.",
                    credential.issuer()
                )),
            );
            for rule in [Rule::RootDelegation, Rule::QviDelegation] {
                checks.not_reached(rule, credential, "No root of the policy is found.");
            }
            return;
        };
        checks.add(Rule::ExternalIssuer, credential, Ok(()));
        let delegated = |pre: &str, by: &dyn Fn(&str) -> bool, what: &str| {
            let state = self
                .latest(pre)?
                .ok_or_else(|| format!("The key event log of {pre} is not held."))?;
            match state.delegator.as_deref() {
                Some(delegator) if by(delegator) => Ok(()),
                Some(delegator) => Err(format!(
                    "{pre} is delegated by {delegator}, and not by {what}."
                )),
                None => Err(format!("{pre} is not a delegated identifier.")),
            }
        };
        checks.add(
            Rule::RootDelegation,
            credential,
            delegated(
                credential.issuer(),
                &|delegator| delegator == root.root,
                &format!("the root {}", root.root),
            ),
        );
        checks.add(
            Rule::QviDelegation,
            credential,
            match credential.recipient() {
                None => Err("It names no holder.".into()),
                Some(qvi) => delegated(
                    qvi,
                    &|delegator| root.external.iter().any(|e| e == delegator),
                    "an external identifier the policy names under this root",
                ),
            },
        );
    }

    /// What the credential says, by itself and against the one above.
    fn content(&self, checks: &mut Checks, unchecked: &mut Vec<String>) {
        let (kind, credential) = (self.link.kind, self.on());
        let lei = text(credential, "LEI");
        checks.add(
            Rule::Lei,
            credential,
            unless(lei.is_some_and(is_lei), || {
                "Its LEI is missing, or is not 18 capital letters and digits with 2 check digits that hold."
                    .into()
            }),
        );
        if kind == Kind::Qvi {
            let days = credential
                .attributes()
                .and_then(|attributes| attributes.get("gracePeriod"));
            checks.add(
                Rule::GracePeriod,
                credential,
                unless(
                    days.is_none_or(|days| days.as_u64().is_some_and(|days| days >= 90)),
                    || "It states a grace period of fewer than 90 days.".into(),
                ),
            );
        }
        checks.add(Rule::Holder, credential, self.holder(unchecked));
        if let Some(role) = kind.role_field() {
            let blank = |name: &str| text(credential, name).is_none_or(|t| t.trim().is_empty());
            checks.add(
                Rule::Named,
                credential,
                unless(!blank("personLegalName") && !blank(role), || {
                    "The person's name or the role is missing or blank.".into()
                }),
            );
        }
        let Some(above) = self.above else { return };
        let same = |here: &str, there: &str| {
            let here = text(credential, here);
            here.is_some() && here == text(&above.credential, there)
        };
        if kind != Kind::LegalEntity {
            checks.add(
                Rule::LeiChain,
                credential,
                unless(same("LEI", "LEI"), || {
                    format!(
                        "Its LEI is not the one in the {} credential above.",
                        above.kind
                    )
                }),
            );
        }
        if let (
            Kind::Oor | Kind::Ecr,
            Kind::OorAuthorization | Kind::EcrAuthorization,
            Some(role),
        ) = (kind, above.kind, kind.role_field())
        {
            for (rule, here, there, what) in [
                (Rule::AuthorizedHolder, "i", "AID", "holder"),
                (
                    Rule::AuthorizedName,
                    "personLegalName",
                    "personLegalName",
                    "person's name",
                ),
                (Rule::AuthorizedRole, role, role, "role"),
            ] {
                checks.add(
                    rule,
                    credential,
                    unless(same(here, there), || {
                        format!("Its {what} is not the one in the authorization.")
                    }),
                );
            }
        }
    }

    fn holder(&self, unchecked: &mut Vec<String>) -> Answer {
        let Some(holder) = self.on().recipient() else {
            return Err("It names no holder.".into());
        };
        if !is_identifier(holder) {
            return Err("Its holder is not a KERI identifier.".into());
        }
        if matches!(keys::is_transferable(holder), Ok(false)) {
            return Err(format!("The keys of {holder} cannot rotate."));
        }
        let log = self.held.log.read(holder).map_err(unread)?;
        if log.is_some_and(|kel| kel.is_duplicitous()) {
            unchecked.push(format!(
                "The key event log of the holder {holder} has two versions of an event, so who controls it now is in doubt."
            ));
        }
        match self.latest(holder)? {
            Some(state) => unless(state.transferable(), || {
                format!("The identifier {holder} is abandoned: its keys cannot rotate.")
            }),
            None => {
                unchecked.push(format!(
                    "The key event log of the holder {holder} is not held, so whether its keys can rotate is not known."
                ));
                Ok(())
            }
        }
    }

    /// Whether the credential stands, by its registry and by openkeri's own checks.
    fn state(&self, checks: &mut Checks, revoked: &mut Vec<Revocation>) {
        let credential = self.on();
        match self.report.map(|report| &report.status) {
            Some(Status::Issued { .. }) => checks.add(Rule::NotRevoked, credential, Ok(())),
            // openkeri does not find it verified, so the rule after this one, or one before,
            // has failed.
            Some(Status::NotIssued) | None => checks.not_reached(
                Rule::NotRevoked,
                credential,
                "Nothing held shows that it was issued.",
            ),
            Some(Status::Revoked { .. }) => {
                let dated = self.revocation_date();
                let why = match &dated {
                    Some(dated) => format!("Its issuer revoked it, at {dated}."),
                    None => "Its issuer revoked it.".into(),
                };
                revoked.push(Revocation {
                    credential: credential.said().to_string(),
                    dated,
                });
                checks.add(Rule::NotRevoked, credential, Err(why));
            }
        }
        if checks.any_failed() {
            checks.not_reached(Rule::Verifies, credential, "A rule before it failed.");
        } else {
            checks.add(
                Rule::Verifies,
                credential,
                match self.report {
                    // Each problem is openkeri's. The schema rule held, so none quotes the
                    // credential's attributes.
                    Some(report) => unless(report.ok, || report.problems.join(" ")),
                    None => Err("openkeri did not reach it.".into()),
                },
            );
        }
        if let Some(limit) = &self.policy.max_age {
            let asked = self.report.and_then(|report| report.asked_at.as_deref());
            checks.add(
                Rule::StateAge,
                credential,
                match limit.exceeded(asked) {
                    Ok(None) => Ok(()),
                    Ok(Some(why)) => Err(why),
                    Err(e) => Err(format!("The time given as now cannot be read: {e}.")),
                },
            );
        }
    }

    /// The date and time the event that revoked the credential states, in either kind of
    /// registry.
    fn revocation_date(&self) -> Option<String> {
        let credential = self.on();
        let id = credential.registry()?;
        if let Some(registry) = self.held.registries.registry(id).ok()? {
            let history = registry.history(credential.said()).ok()?;
            let (event, _) = history.last()?;
            return event.ked.get("dt")?.as_str().map(str::to_string);
        }
        let State::Stated(standing) = self.held.states.state(id, credential.said()).ok()? else {
            return None;
        };
        let registry = self.held.states.registry(id).ok()??;
        let event = registry
            .events()
            .filter_map(Result::ok)
            .find(|event| event.sn() == standing.at)?;
        event.sad.get("dt")?.as_str().map(str::to_string)
    }

    /// What the policy accepts, of the credential asked about.
    fn accepted(&self, checks: &mut Checks) {
        let (kind, credential) = (self.link.kind, self.on());
        if let Some(types) = &self.policy.types {
            checks.add(
                Rule::AcceptedType,
                credential,
                unless(types.contains(&kind), || {
                    format!("The policy does not accept the type {kind}.")
                }),
            );
        }
        if let Some(roles) = &self.policy.roles {
            let role = kind.role_field().and_then(|field| text(credential, field));
            checks.add(
                Rule::AcceptedRole,
                credential,
                match role {
                    None => Err("It states no role, and the policy asks for one.".into()),
                    Some(role) => unless(roles.iter().any(|r| r == role), || {
                        "The policy does not accept its role.".into()
                    }),
                },
            );
        }
        if let Some(leis) = &self.policy.leis {
            let lei = text(credential, "LEI");
            checks.add(
                Rule::AcceptedLei,
                credential,
                unless(lei.is_some_and(|lei| leis.iter().any(|l| l == lei)), || {
                    "The policy does not accept its LEI.".into()
                }),
            );
        }
    }

    /// How the issuer kept its keys when it issued the credential; and how the root, and the
    /// holder of the credential asked about, keep them now.
    fn keys(&self, checks: &mut Checks, unchecked: &mut Vec<String>, leaf: bool) {
        let credential = self.on();
        let issuer = match self.link.kind {
            Kind::Qvi => Party::Gleif,
            Kind::LegalEntity | Kind::Oor => Party::Qvi,
            Kind::OorAuthorization | Kind::EcrAuthorization => Party::LegalEntity,
            Kind::Ecr => match self.above.map(|above| above.kind) {
                Some(Kind::LegalEntity) => Party::LegalEntity,
                _ => Party::Qvi,
            },
        };
        let mut found: Vec<(Rule, Answer)> = Vec::new();
        match self.at_issuance() {
            Ok(Some(state)) => {
                found.extend(issuer.kept(&state));
                found.push((Rule::SigningKeys, signing_keys(&state)));
            }
            Ok(None) => {
                for rule in issuer.rules().iter().chain(&[Rule::SigningKeys]) {
                    // Without an issuance openkeri does not find the credential verified, so
                    // another rule has failed.
                    checks.not_reached(
                        *rule,
                        credential,
                        "The issuer's keys when it issued the credential are not known.",
                    );
                }
            }
            Err(why) => found.push((Rule::SigningKeys, Err(why))),
        }
        if self.link.kind == Kind::Qvi {
            if let Some(root) = anchor(self.policy, credential.issuer()) {
                match self.latest(&root.root) {
                    Ok(Some(state)) => found.extend(Party::Gleif.kept(&state)),
                    Ok(None) => found.push((
                        Rule::GleifKeys,
                        Err(format!("The key event log of {} is not held.", root.root)),
                    )),
                    Err(why) => found.push((Rule::GleifKeys, Err(why))),
                }
            }
        }
        let holder = match self.link.kind {
            Kind::Qvi => Some(Party::Qvi),
            Kind::LegalEntity => Some(Party::LegalEntity),
            _ => None,
        };
        if let (true, Some(party), Some(pre)) = (leaf, holder, credential.recipient()) {
            match self.latest(pre) {
                Ok(Some(state)) => found.extend(party.kept(&state)),
                Ok(None) => unchecked.push(format!(
                    "The key event log of the holder {pre} is not held, so how it keeps its keys is not known."
                )),
                Err(why) => found.push((party.rules()[0], Err(why))),
            }
        }
        // One line for each rule: the first answer that it does not hold, where there is one.
        let mut rules: Vec<Rule> = found.iter().map(|(rule, _)| *rule).collect();
        rules.sort();
        rules.dedup();
        for rule in rules {
            let answer = found
                .iter()
                .filter(|(of, _)| *of == rule)
                .find_map(|(_, answer)| answer.clone().err())
                .map_or(Ok(()), Err);
            checks.add(rule, credential, answer);
        }
    }

    /// The issuer's key state as of the event that anchored the issuance.
    fn at_issuance(&self) -> std::result::Result<Option<KeyState>, String> {
        let at = match self.report.map(|report| &report.status) {
            Some(Status::Issued { anchored_at }) => *anchored_at,
            Some(Status::Revoked { issued_at, .. }) => *issued_at,
            Some(Status::NotIssued) | None => return Ok(None),
        };
        let read = || -> Result<Option<KeyState>> {
            Ok(match self.held.log.read(self.on().issuer())? {
                Some(kel) => kel.state_at(at)?.map(|state| state.into_owned()),
                None => None,
            })
        };
        read().map_err(unread)
    }

    fn latest(&self, pre: &str) -> std::result::Result<Option<KeyState>, String> {
        latest(self.held, pre).map_err(unread)
    }
}

/// The latest key state of an identifier, where its log is held.
fn latest(held: &Held, pre: &str) -> Result<Option<KeyState>> {
    Ok(held.log.read(pre)?.and_then(|kel| kel.state().cloned()))
}

fn unread(error: openkeri::Error) -> String {
    format!("What is held could not be read: {error}.")
}

fn is_identifier(pre: &str) -> bool {
    openkeri::acdc::is_said(pre) || (Algorithm::of_key(pre).is_ok() && cesr::decode(pre).is_ok())
}

/// The root of the policy that has this external identifier.
fn anchor<'a>(policy: &'a Policy, external: &str) -> Option<&'a Root> {
    policy
        .roots
        .iter()
        .find(|root| root.external.iter().any(|e| e == external))
}

/// Whether the credential validates against its published schema. The answer names the places
/// that do not, and not what is there: it may be a person's name.
fn against_schema(kind: Kind, credential: &Credential) -> Answer {
    let Value::Object(published) = kind.published() else {
        return Err("The published schema is not a map.".into());
    };
    let failures = schema::validate(published, credential, &|_| None)
        .map_err(|e| format!("It could not be validated: {e}."))?;
    if failures.is_empty() {
        return Ok(());
    }
    let mut places: Vec<&str> = failures
        .iter()
        .map(|failure| {
            failure
                .strip_prefix("at /")
                .and_then(|rest| rest.split([':', '/']).next())
                .filter(|label| credential.sad.contains_key(*label))
                .unwrap_or("top level")
        })
        .collect();
    places.dedup();
    Err(format!(
        "It does not validate against the schema {}, at: {}.",
        kind.schema(),
        places.join(", ")
    ))
}

/// Whether the rules section says what the type's must: in full, or by the digest of a section
/// that does.
fn rules(kind: Kind, credential: &Credential) -> Answer {
    match credential.sad.get("r") {
        None => Err("It has no rules section.".into()),
        Some(Value::String(digest)) => {
            let expected = kind
                .rules()
                .map_err(|e| format!("The published rules have no digest: {e}."))?;
            if expected.get("d").and_then(Value::as_str) == Some(digest) {
                return Ok(());
            }
            Err(if digest == SCRIPTS_RULES {
                "Its rules are given by the digest in the rules files of GLEIF's issuing scripts, which is the digest of none of the published texts."
                    .into()
            } else {
                "Its rules are given by a digest that is not the digest of the published texts."
                    .into()
            })
        }
        Some(Value::Object(block)) => {
            let clauses = kind.clauses();
            for (name, text) in &clauses {
                let clause = block.get(*name).and_then(Value::as_object);
                let Some(clause) = clause else {
                    return Err(format!("Its rules have no '{name}'."));
                };
                if clause.get("l").and_then(Value::as_str) != Some(*text) {
                    return Err(format!(
                        "The text of its '{name}' is not the published one."
                    ));
                }
                if clause.keys().any(|key| key != "l" && key != "d") {
                    return Err(format!("Its '{name}' says more than the published text."));
                }
            }
            unless(
                block
                    .keys()
                    .all(|key| key == "d" || clauses.iter().any(|(name, _)| name == key)),
                || "Its rules have a clause that is not published for the type.".into(),
            )
        }
        Some(_) => Err("Its rules are not a map.".into()),
    }
}

/// Whose keys a key rule is about.
#[derive(Clone, Copy)]
enum Party {
    Gleif,
    Qvi,
    LegalEntity,
}

impl Party {
    fn rules(self) -> &'static [Rule] {
        match self {
            Party::Gleif => &[Rule::GleifKeys, Rule::GleifWitnesses],
            Party::Qvi => &[Rule::QviKeys, Rule::QviWitnesses, Rule::QviDelegates],
            Party::LegalEntity => &[Rule::LegalEntityKeys],
        }
    }

    /// What the party's key state comes to under its rules.
    fn kept(self, state: &KeyState) -> Vec<(Rule, Answer)> {
        let held = state.keys.len();
        let several = |least: usize| {
            if held < least {
                Err(format!(
                    "{} is held by {held} keys, and {least} or more are called for.",
                    state.pre
                ))
            } else {
                unless(!one_signs_alone(state), || {
                    format!("One key of {} can sign for it alone.", state.pre)
                })
            }
        };
        match self {
            Party::Gleif => vec![
                (Rule::GleifKeys, several(2)),
                (Rule::GleifWitnesses, witness_pool(state)),
            ],
            Party::Qvi => vec![
                (Rule::QviKeys, several(3)),
                (
                    Rule::QviWitnesses,
                    match state.registrar_backers {
                        true => unless(
                            !state.witnesses.is_empty() && state.witness_threshold > 0,
                            || format!("{} needs no ledger registrar's receipt.", state.pre),
                        ),
                        false => witness_pool(state),
                    },
                ),
                (
                    Rule::QviDelegates,
                    unless(state.config.iter().any(|c| c == "DND"), || {
                        format!("{} does not state DND (do not delegate).", state.pre)
                    }),
                ),
            ],
            Party::LegalEntity => vec![(
                Rule::LegalEntityKeys,
                unless(held < 2 || !one_signs_alone(state), || {
                    format!("One key of {} can sign for it alone.", state.pre)
                }),
            )],
        }
    }
}

fn one_signs_alone(state: &KeyState) -> bool {
    (0..state.keys.len()).any(|key| state.threshold.satisfied_by(&[key as u32]))
}

/// 5 witnesses or more, and a threshold that KERI's algorithm for witness agreement finds
/// sufficient where about a third of them are at fault.
fn witness_pool(state: &KeyState) -> Answer {
    let pool = state.witnesses.len() as u64;
    if state.registrar_backers || pool < 5 {
        return Err(format!(
            "{} has {} witnesses, and 5 or more are called for.",
            state.pre,
            if state.registrar_backers { 0 } else { pool }
        ));
    }
    let sufficient = immune(pool, (pool - 1) / 3).map(|range| *range.start());
    unless(
        sufficient.is_some_and(|least| state.witness_threshold >= least),
        || {
            format!(
                "{} asks for {} receipts of {pool} witnesses, which is not a sufficient majority.",
                state.pre, state.witness_threshold
            )
        },
    )
}

fn signing_keys(state: &KeyState) -> Answer {
    let ed25519 = |key: &String| matches!(Algorithm::of_key(key), Ok((Algorithm::Ed25519, _)));
    unless(state.keys.iter().all(ed25519), || {
        format!("A key of {} is not an Ed25519 key.", state.pre)
    })
}

fn facts(credential: &Credential, chain: &[Link], held: &Held) -> Option<Facts> {
    let kind = chain.last()?.kind;
    let top = chain.first().filter(|link| link.kind == Kind::Qvi)?;
    Some(Facts {
        kind,
        lei: text(credential, "LEI")?.to_string(),
        role: kind
            .role_field()
            .and_then(|field| text(credential, field))
            .map(str::to_string),
        holder: credential.recipient()?.to_string(),
        qvi: top.holder.clone()?,
        external: top.issuer.clone(),
        root: latest(held, &top.issuer).ok()??.delegator?,
    })
}

/// What no log, registry or credential shows, and what the policy left out.
fn notes(credential: &Credential, policy: &Policy, chain: &[Link], unchecked: &mut Vec<String>) {
    unchecked.push(match credential.recipient() {
        Some(holder) => format!(
            "Whether the one who presents the credential controls its holder's identifier {holder}."
        ),
        None => "Who may present the credential: it names no holder.".into(),
    });
    unchecked.push(
        "Whether the LEI is registered and active: GLEIF's register of LEIs was not asked.".into(),
    );
    unchecked.push(
        "When the key event logs were last asked for: a later rotation or a second version of an event would not show."
            .into(),
    );
    unchecked.push(
        "What the framework asks of the issuers outside their logs, such as how a person's identity was checked."
            .into(),
    );
    let direct = chain
        .windows(2)
        .any(|pair| matches!((pair[0].kind, pair[1].kind), (Kind::LegalEntity, Kind::Ecr)));
    if direct {
        unchecked.push(
            "Whether the legal entity issued an authorization for this role, as the framework asks: the schema has no edge to name both."
                .into(),
        );
    }
    if policy.max_age.is_none() {
        unchecked.push("The age of the registries' state: the policy sets no limit.".into());
    }
    if policy.key_rules == KeyRules::Reported {
        unchecked.push(
            "How the issuers keep their keys does not count: the policy asks only to be told."
                .into(),
        );
    }
}
