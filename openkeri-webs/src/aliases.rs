//! The designated aliases credential: the ACDC in which an identifier names the `did:webs` and
//! `did:web` identifiers it answers to.
//!
//! The credential is one of keripy's version 1 form, with a registry that records its issuance
//! and its revocation. Its schema and its rules section are fixed, and each is known by its
//! digest.

use openkeri::acdc::{self, Credential, Terms};
use openkeri::kel::Log;
use openkeri::tel::{Registries, Status};
use openkeri::verify;
use serde_json::{json, Map, Value};

use crate::{err, Did, Result};

/// The digest of the schema of a designated aliases credential.
pub const SCHEMA: &str = "EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5";

/// The digest of its rules section.
pub const RULES: &str = "EEVTx0jLLZDQq8a5bXrXgVP0JDP7j8iDym9Avfo8luLw";

/// The schema, as the reference implementation publishes it: the JSON whose digest is
/// [`SCHEMA`]. A controller serves it to those who validate credentials against schemas.
pub fn schema() -> &'static str {
    include_str!("designated-aliases-schema.json")
}

/// The rules section of the schema, with its digest left empty for the credential's maker to
/// fill in: the four rules every designated aliases credential has.
pub fn rules() -> Value {
    let rule = |text: &str| json!({ "l": text });
    json!({
        "d": "",
        "aliasDesignation": rule(
            "The issuer of this ACDC designates the identifiers in the ids field as the only \
             allowed namespaced aliases of the issuer's AID."
        ),
        "usageDisclaimer": rule(
            "This attestation only asserts designated aliases of the controller of the AID, that \
             the AID controlled namespaced alias has been designated by the controller. It does \
             not assert that the controller of this AID has control over the infrastructure or \
             anything else related to the namespace other than the included AID."
        ),
        "issuanceDisclaimer": rule(
            "All information in a valid and non-revoked alias designation assertion is accurate \
             as of the date specified."
        ),
        "termsOfUse": rule(
            "Designated aliases of the AID must only be used in a manner consistent with the \
             expressed intent of the AID controller."
        ),
    })
}

/// A designated aliases credential of `issuer` in its `registry`, for the identifiers `ids` in
/// that order, stated at `dt`. Each must be a `did:webs` or a `did:web` of the issuer, and none
/// may be there twice. The credential is not issued until its registry has the issuance event,
/// anchored in the issuer's log ([`openkeri::tel::issue`]).
pub fn designate(issuer: &str, registry: &str, ids: &[String], dt: &str) -> Result<Credential> {
    check(issuer, ids)?;
    let mut data = Map::new();
    data.insert("ids".into(), json!(ids));
    acdc::credential(&Terms {
        issuer: issuer.into(),
        schema: SCHEMA.into(),
        registry: Some(registry.into()),
        dt: dt.into(),
        data,
        rules: Some(rules()),
        ..Terms::default()
    })
}

/// The rules for a list of aliases to designate: at least one, each of the issuer, none twice.
fn check(issuer: &str, ids: &[String]) -> Result<()> {
    if ids.is_empty() {
        return err("a designated aliases credential names at least one identifier");
    }
    for (at, id) in ids.iter().enumerate() {
        of_issuer(issuer, id)?;
        if ids[..at].contains(id) {
            return err(format!("the designated alias '{id}' is named twice"));
        }
    }
    Ok(())
}

/// An alias is a `did:webs` or a `did:web` whose last part is the issuer.
fn of_issuer(issuer: &str, id: &str) -> Result<()> {
    let own = Did::new("invalid", None, &[], issuer)?;
    if !own.same_aid(id) {
        return err(format!(
            "the designated alias '{id}' is not a did:webs or a did:web of {issuer}"
        ));
    }
    Ok(())
}

/// Whether a credential is one of designated aliases by `aid`: it has the schema, and `aid`
/// issued it.
pub fn is_designation(credential: &Credential, aid: &str) -> bool {
    credential.schema() == SCHEMA && credential.issuer() == aid
}

/// The identifiers `aid` designates: those of each of its designated aliases credentials among
/// `credentials` that its registry shows issued and not revoked, in the order of the
/// credentials' digests, each identifier once.
///
/// A credential that was never issued here, or is revoked, designates nothing and is passed
/// over. A credential of the schema that is issued and not what the schema and this method
/// allow is an error: fields beside `d`, `dt` and `ids` among its attributes, another rules
/// section, a section held as its digest only, an identifier of another AID or of a method
/// other than `did:webs` and `did:web` (the issuer's own `did:keri` is passed over, since every
/// document has it), or a chain that does not verify.
pub fn designated(
    aid: &str,
    credentials: &[Credential],
    log: &Log,
    registries: &Registries,
) -> Result<Vec<String>> {
    let mut own: Vec<&Credential> = credentials
        .iter()
        .filter(|credential| is_designation(credential, aid))
        .collect();
    own.sort_by(|a, b| a.said().cmp(b.said()));
    own.dedup_by(|a, b| a.said() == b.said());
    let mut all: Vec<String> = Vec::new();
    for credential in own {
        let report = verify::credential(credential, log, registries, &|_| None);
        if !matches!(report.status, Status::Issued { .. }) {
            continue;
        }
        if !report.ok {
            return err(format!(
                "the designated aliases credential {} does not verify: {}",
                credential.said(),
                report.problems.join("; ")
            ));
        }
        for id in ids(credential)? {
            if !all.contains(&id) {
                all.push(id);
            }
        }
    }
    Ok(all)
}

/// The identifiers a credential names, where it is what its schema allows.
fn ids(credential: &Credential) -> Result<Vec<String>> {
    let said = credential.said();
    let refuse = |what: &str| err(format!("the designated aliases credential {said} {what}"));
    if credential
        .sad
        .get("v")
        .and_then(Value::as_str)
        .map(|v| &v[..v.len().min(6)])
        != Some("ACDC10")
    {
        return refuse("is not an ACDC of version 1");
    }
    let top: Vec<&str> = credential.sad.keys().map(String::as_str).collect();
    if top != ["v", "d", "i", "ri", "s", "a", "r"] {
        return refuse("does not have the fields v, d, i, ri, s, a, r");
    }
    let Some(attributes) = credential.sad.get("a").and_then(Value::as_object) else {
        return refuse("does not hold its attributes in full");
    };
    let fields: Vec<&str> = attributes.keys().map(String::as_str).collect();
    if fields != ["d", "dt", "ids"] {
        return refuse("has attributes other than d, dt and ids");
    }
    match credential.sad.get("r").and_then(Value::as_object) {
        Some(rules) if rules.get("d").and_then(Value::as_str) == Some(RULES) => {}
        Some(_) => return refuse("has a rules section other than the one of its schema"),
        None => return refuse("does not hold its rules section in full"),
    }
    let listed = attributes.get("ids").and_then(Value::as_array);
    let ids: Option<Vec<String>> = listed.and_then(|ids| {
        ids.iter()
            .map(|id| id.as_str().map(str::to_string))
            .collect()
    });
    let Some(mut ids) = ids else {
        return refuse("has ids that are not a list of texts");
    };
    let stated = attributes.get("dt").and_then(Value::as_str);
    if stated
        .and_then(|dt| openkeri::cesr::instant(dt).ok())
        .is_none()
    {
        return refuse("has a dt that is not a date and time");
    }
    // The did:keri of the issuer is in every document, designated or not.
    let keri = format!("did:keri:{}", credential.issuer());
    ids.retain(|id| *id != keri);
    for id in &ids {
        of_issuer(credential.issuer(), id)?;
    }
    Ok(ids)
}
