//! The DID document of a `did:webs`, derived from what a caller holds and has verified.

use std::collections::BTreeMap;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::kel::{KeyState, Log};
use openkeri::threshold::{Threshold, Weight};
use serde_json::{json, Map, Value};

use crate::did::sn_text;
use crate::{err, key, Did, KeyFormat, Result};

/// What a document is derived from. Each part is something the caller has verified:
/// [`document`] derives and checks nothing against a signature.
#[derive(Clone, Copy)]
pub struct Held<'a> {
    /// The log of the identifier, and of its delegator where it has one.
    pub log: &'a Log,
    /// The endpoint replies accepted for the identifier, its witnesses, mailboxes and agents.
    pub endpoints: &'a Endpoints,
    /// The designated aliases in force, in the order they were designated: each identifier in
    /// the `ids` of a designated aliases credential that the identifier issued and has not
    /// revoked.
    pub aliases: &'a [String],
    /// For a delegated identifier: an introduction (OOBI URL) to its delegator. With none,
    /// [`delegator_oobi`] makes one from the delegator's witnesses.
    pub delegator_oobi: Option<&'a str>,
}

/// The metadata of a derived document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// The sequence number of the last key event the document was derived from.
    pub version: u128,
    /// The sequence number of the event after it, where an earlier version was asked for.
    pub next_version: Option<u128>,
    /// The other designated aliases that are `did:webs` identifiers.
    pub equivalent: Vec<String>,
    /// Whether the identifier has given up its keys: no key can follow the ones it has.
    pub deactivated: bool,
}

impl Metadata {
    /// The metadata as the `didDocumentMetadata` of a resolution result.
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("versionId".into(), sn_text(self.version).into());
        if let Some(next) = self.next_version {
            out.insert("nextVersionId".into(), sn_text(next).into());
        }
        out.insert("equivalentId".into(), json!(self.equivalent));
        if self.deactivated {
            out.insert("deactivated".into(), true.into());
        }
        Value::Object(out)
    }
}

/// A derived document and its metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct Derived {
    pub document: Value,
    pub metadata: Metadata,
}

/// Derives the document of `did` from what is held.
///
/// With `version`, the keys and witnesses are those the log had at that sequence number; the
/// caller gives the aliases that were in force then. The endpoints are the ones held now, as
/// the specification has it.
///
/// It is an error where the log of the identifier is not held, where `did` is not among the
/// aliases, where an alias is not a `did:webs` or `did:web` of the same KERI identifier, where
/// the threshold has more than one clause or weighs a group of keys (the specification has a
/// rule for one list of weights only), and where the identifier is delegated and its
/// introduction to its delegator fails [`delegator_oobi`].
pub fn document(did: &Did, held: &Held, version: Option<u128>, keys: KeyFormat) -> Result<Derived> {
    let aid = did.aid();
    let Some(kel) = held.log.read(aid)? else {
        return err(format!("the log of {aid} is not held"));
    };
    let Some(latest) = kel.state().map(|state| state.sn) else {
        return err(format!("the log of {aid} is empty"));
    };
    let sn = version.unwrap_or(latest);
    let Some(state) = kel.state_at(sn)? else {
        return err(format!(
            "versionId {} is not the sequence number of an event of the log, whose last is {}",
            sn_text(sn),
            sn_text(latest)
        ));
    };
    let subject = did.as_str();

    let methods = verification_methods(did, &state, keys)?;
    let relationships: Vec<Value> = match state.threshold {
        Threshold::Simple(1) => state.keys.iter().map(|k| key::id(k).into()).collect(),
        _ => vec![key::id(aid).into()],
    };

    let mut services = Vec::new();
    if !state.registrar_backers {
        for witness in &state.witnesses {
            services.extend(service(held.endpoints, witness, "witness")?);
        }
    }
    for role in ["mailbox", "agent"] {
        let mut eids = held.endpoints.authorized(aid, role, held.log)?;
        eids.sort();
        for eid in eids {
            services.extend(service(held.endpoints, &eid, role)?);
        }
    }
    if let Some(delegator) = &state.delegator {
        services.push(delegator_service(held, &kel, delegator)?);
    }

    let (also_known_as, equivalent) = aliases(did, held.aliases)?;

    let mut document = Map::new();
    document.insert("id".into(), subject.into());
    document.insert("controller".into(), subject.into());
    document.insert("verificationMethod".into(), methods.into());
    document.insert("authentication".into(), relationships.clone().into());
    document.insert("assertionMethod".into(), relationships.into());
    document.insert("service".into(), services.into());
    document.insert("alsoKnownAs".into(), also_known_as.into());
    Ok(Derived {
        document: Value::Object(document),
        metadata: Metadata {
            version: sn,
            next_version: (version.is_some() && sn < latest).then_some(sn + 1),
            equivalent,
            deactivated: state.next.is_empty(),
        },
    })
}

/// The verification methods of `did` at a key state: one for each key in the form asked for,
/// and before them, for a threshold above one or a list of weights, a `ConditionalProof2022`
/// that names them.
pub fn verification_methods(did: &Did, state: &KeyState, keys: KeyFormat) -> Result<Vec<Value>> {
    if state.pre != did.aid() {
        return err(format!(
            "the key state is of {}, not of {}",
            state.pre,
            did.aid()
        ));
    }
    let mut methods: Vec<Value> = conditional_proof(state, did.as_str())?
        .into_iter()
        .collect();
    for k in &state.keys {
        methods.push(key::method(k, did.as_str(), keys)?);
    }
    Ok(methods)
}

/// The `ConditionalProof2022` method of a threshold above one, or of a list of weights.
fn conditional_proof(state: &KeyState, subject: &str) -> Result<Option<Value>> {
    let head = |threshold: u64| {
        let mut method = Map::new();
        method.insert("id".into(), key::id(&state.pre).into());
        method.insert("type".into(), "ConditionalProof2022".into());
        method.insert("controller".into(), subject.into());
        method.insert("threshold".into(), threshold.into());
        method
    };
    match &state.threshold {
        Threshold::Simple(0) => err("a threshold of no keys has no document"),
        Threshold::Simple(1) => Ok(None),
        Threshold::Simple(n) => {
            let mut method = head(*n);
            let conditions: Vec<Value> = state.keys.iter().map(|k| key::id(k).into()).collect();
            method.insert("conditionThreshold".into(), conditions.into());
            Ok(Some(Value::Object(method)))
        }
        Threshold::Weighted(clauses) => {
            let [clause] = clauses.as_slice() else {
                return err("the specification has a rule for one list of weights, and this threshold has more than one clause");
            };
            let mut weights = Vec::new();
            for weight in clause {
                match weight {
                    Weight::Key(n, d) => weights.push((*n, *d)),
                    Weight::Group(..) => {
                        return err("the specification has a rule for one weight for each key, and this threshold weighs a group of keys");
                    }
                }
            }
            if weights.len() != state.keys.len() {
                return err("the threshold does not have one weight for each key");
            }
            // The lowest common denominator, and each weight as its numerator over it.
            let mut lcd: u64 = 1;
            for (_, d) in &weights {
                lcd = lcm(lcd, *d)?;
            }
            let mut conditions = Vec::new();
            for ((n, d), k) in weights.iter().zip(&state.keys) {
                let Some(weight) = n.checked_mul(lcd / d) else {
                    return err(
                        "the weights of the threshold are too large to write over one denominator",
                    );
                };
                conditions.push(json!({ "condition": key::id(k), "weight": weight }));
            }
            let mut method = head(lcd);
            method.insert("conditionWeightedThreshold".into(), conditions.into());
            Ok(Some(Value::Object(method)))
        }
    }
}

fn lcm(a: u64, b: u64) -> Result<u64> {
    let gcd = {
        let (mut x, mut y) = (a, b);
        while y != 0 {
            (x, y) = (y, x % y);
        }
        x
    };
    match (a / gcd).checked_mul(b) {
        Some(lcm) => Ok(lcm),
        None => err("the weights of the threshold are too large to write over one denominator"),
    }
}

/// The service of `eid` in `role`: its URL for each scheme. None where it has signed for no URL.
fn service(endpoints: &Endpoints, eid: &str, role: &str) -> Result<Option<Value>> {
    let urls: BTreeMap<String, String> = endpoints
        .locations(eid)?
        .into_iter()
        .map(|e| (e.scheme, e.url))
        .collect();
    if urls.is_empty() {
        return Ok(None);
    }
    Ok(Some(json!({
        "id": format!("#{eid}/{role}"),
        "type": role,
        "serviceEndpoint": urls,
    })))
}

/// The introduction (OOBI URL) to `delegator` that the document of its delegate has.
///
/// A URL that is given is held to the form of an introduction that names the delegator. Where
/// it names a witness (`/oobi/{delegator}/witness/{witness}`), that witness is one of the
/// delegator's in the log held, and where a location that the witness signed is held, the
/// URL is that location followed by the path.
///
/// With no URL given the rule gives one: the first witness of the delegator, in its log's
/// order, with a location it signed that is held. The location is its `https` one, or else
/// its `http` one, and the URL is the location and `/oobi/{delegator}/witness/{witness}`,
/// which is where keripy's witness serves the log.
///
/// It is an error where no URL is given and the rule gives none.
pub fn delegator_oobi(
    log: &Log,
    endpoints: &Endpoints,
    delegator: &str,
    given: Option<&str>,
) -> Result<String> {
    let witnesses = match log.read(delegator)? {
        Some(kel) => kel.state().map(|s| s.witnesses.clone()).unwrap_or_default(),
        None => Vec::new(),
    };
    let at = |location: &str, witness: &str| {
        format!(
            "{}/oobi/{delegator}/witness/{witness}",
            location.trim_end_matches('/')
        )
    };
    let Some(url) = given else {
        for witness in &witnesses {
            let locations = endpoints.locations(witness)?;
            for scheme in ["https", "http"] {
                if let Some(location) = locations.iter().find(|e| e.scheme == scheme) {
                    return Ok(at(&location.url, witness));
                }
            }
        }
        return err(format!(
            "the identifier is delegated: its document names an introduction (OOBI URL) to its delegator {delegator}. None was given, and no witness of the delegator has a signed location held to make one from"
        ));
    };
    let oobi = Oobi::parse(url)?;
    if oobi.id.as_deref() != Some(delegator) {
        return err(format!(
            "'{url}' is not an introduction to the delegator {delegator}"
        ));
    }
    if let (Some("witness"), Some(witness)) = (oobi.role.as_deref(), oobi.eid.as_deref()) {
        if !witnesses.iter().any(|w| w == witness) {
            return err(format!(
                "'{url}' names the witness {witness}, which is not a witness of the delegator {delegator}"
            ));
        }
        let locations = endpoints.locations(witness)?;
        if !locations.is_empty() && !locations.iter().any(|e| at(&e.url, witness) == url) {
            return err(format!(
                "'{url}' is not at a location that the witness {witness} signed"
            ));
        }
    }
    Ok(url.into())
}

/// The service that names where the delegator's log is found. Its `id` is the digest in the
/// seal of the delegator's log that commits to the delegated inception: the digest of that
/// event.
fn delegator_service(held: &Held, kel: &openkeri::kel::Kel, delegator: &str) -> Result<Value> {
    let url = delegator_oobi(held.log, held.endpoints, delegator, held.delegator_oobi)?;
    let Some(inception) = kel.event_at(0)? else {
        return err("the log has no inception");
    };
    Ok(json!({
        "id": openkeri::said::text(&inception.ked, "d")?,
        "type": "DelegatorOOBI",
        "serviceEndpoint": url,
    }))
}

/// `alsoKnownAs` and `equivalentId` from the designated aliases: every alias but `did` itself
/// and then the `did:keri`; and the other aliases that are `did:webs`.
fn aliases(did: &Did, designated: &[String]) -> Result<(Vec<Value>, Vec<String>)> {
    if !designated.iter().any(|alias| alias == did.as_str()) {
        return err(format!(
            "{did} is not among the designated aliases of {}",
            did.aid()
        ));
    }
    let (mut known, mut equivalent) = (Vec::<Value>::new(), Vec::new());
    for alias in designated {
        if !did.same_aid(alias) {
            return err(format!(
                "the designated alias '{alias}' is not a did:webs or a did:web of {}",
                did.aid()
            ));
        }
        if alias == did.as_str() || known.iter().any(|k| k == alias) {
            continue;
        }
        known.push(alias.clone().into());
        if alias.starts_with("did:webs:") {
            equivalent.push(alias.clone());
        }
    }
    known.push(did.keri().into());
    Ok((known, equivalent))
}
