//! The schema of a credential. An ACDC's type is its schema: a JSON Schema
//! (2020-12, or draft-07 where it says so) whose `$id` is the schema's own digest, which the
//! credential holds in `s`. A schema is fixed, so nothing in it is fetched:
//! a reference to another schema names that schema by digest, and the
//! caller hands over the schemas it holds.
//!
//! | function | what it does |
//! |---|---|
//! | `said`, `saidify` | the digest of a schema, and the schema with it filled in |
//! | `check` | holds a schema to its digest, its dialect, its version text and its references |
//! | `validate` | validates a credential, in any disclosed form, against its schema |
//! | `validate_full` | the same, with the compact variant of each `oneOf` removed: a full disclosure |
//!
//! A section that may be given by its digest is described by `oneOf` with
//! the digest first and the block second, so one schema validates every
//! disclosed form of a credential. Validation is run by the `jsonschema`
//! crate behind the feature `schema`.

use serde_json::Value;

use crate::acdc::{is_said, Credential};
use crate::cesr;
use crate::digest;
use crate::error::{err, Result};
use crate::said::{self, Kind, Sad};

/// The dialect of the ACDC specification: the identifier of JSON Schema 2020-12. It names the
/// dialect and is never fetched. An issuer publishes a schema in no other, and a schema that
/// states none is read as this one.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The one other dialect a verifier reads: the identifier of JSON Schema draft-07, which every
/// published vLEI schema states. A schema that states it is validated by the rules of draft-07.
pub const DRAFT_07: &str = "http://json-schema.org/draft-07/schema#";

/// Keywords that make a schema depend on where it is evaluated from, which a fixed schema
/// does not use.
const DYNAMIC: [&str; 4] = [
    "$dynamicRef",
    "$dynamicAnchor",
    "$recursiveRef",
    "$recursiveAnchor",
];

fn digest_of(schema: &Sad, code: &str) -> Result<String> {
    let mut filled = schema.clone();
    filled.insert(
        "$id".into(),
        Value::String("#".repeat(cesr::full_size(code)?)),
    );
    digest::digest(code, &said::serialize_as(Kind::Json, &filled)?)
}

/// The schema with its `$id` filled with its own digest.
pub fn saidify(schema: &Sad) -> Result<Sad> {
    let mut out = schema.clone();
    if !out.contains_key("$id") {
        return err("a schema holds its digest in '$id', and this one has no such field");
    }
    out.insert(
        "$id".into(),
        Value::String(digest_of(schema, cesr::DIGEST)?),
    );
    Ok(out)
}

/// The digest in an identifier: the identifier itself, the part after `sad:`, or the last
/// segment of a URL (as in an OOBI). None where the identifier holds no digest.
pub fn said_in(id: &str) -> Option<&str> {
    let id = id.split(['#', '?']).next().unwrap_or(id);
    let last = id
        .strip_prefix("sad:")
        .unwrap_or(id)
        .trim_end_matches('/')
        .rsplit('/')
        .next()?;
    is_said(last).then_some(last)
}

/// The digest a schema holds in `$id`.
pub fn said(schema: &Sad) -> Result<&str> {
    match schema.get("$id") {
        Some(Value::String(id)) => {
            said_in(id).ok_or_else(|| crate::Error(format!("the '$id' {id} holds no digest")))
        }
        _ => err("a schema holds its digest in '$id', and this one has no such field"),
    }
}

fn is_version(text: &str) -> bool {
    let parts: Vec<_> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The references a schema makes to other schemas, by digest. A reference inside the schema
/// (`#/...`) is not one of them.
pub fn references(schema: &Value) -> Result<Vec<String>> {
    let mut out = Vec::new();
    walk(schema, false, &mut out)?;
    out.sort();
    out.dedup();
    Ok(out)
}

fn walk(value: &Value, inside: bool, out: &mut Vec<String>) -> Result<()> {
    match value {
        Value::Array(items) => items.iter().try_for_each(|v| walk(v, true, out)),
        Value::Object(map) => {
            if let Some(found) = DYNAMIC.iter().find(|k| map.contains_key(**k)) {
                return err(format!(
                    "a schema is fixed, and this one uses '{found}', which depends on where it is evaluated from"
                ));
            }
            if let Some(Value::String(target)) = map.get("$ref") {
                if !target.starts_with('#') {
                    match said_in(target) {
                        Some(said) => out.push(said.to_string()),
                        None => {
                            return err(format!(
                                "the reference '{target}' leaves the schema and names no digest"
                            ))
                        }
                    }
                }
            }
            if inside {
                if let Some(Value::String(id)) = map.get("$id") {
                    let Some(held) = said_in(id) else {
                        return err(format!(
                            "the '$id' {id} of a schema inside this one holds no digest"
                        ));
                    };
                    let code = digest::code_of(held).unwrap_or(cesr::DIGEST);
                    if digest_of(map, code)? != held {
                        return err(format!(
                            "the '$id' {id} of a schema inside this one is not that schema's digest"
                        ));
                    }
                }
            }
            map.iter()
                // The values of these are data, not schemas.
                .filter(|(k, _)| !matches!(k.as_str(), "const" | "enum" | "default" | "examples"))
                .try_for_each(|(_, v)| walk(v, true, out))
        }
        _ => Ok(()),
    }
}

/// Holds a schema to the rules of the ACDC specification: its `$id` is its bare digest, its
/// `$schema`, where it has one, is a dialect this crate validates (2020-12, or draft-07, which
/// only a reader accepts), its `version`, where it has one, is `major.minor.patch`, a schema bundled inside it holds its own digest in its `$id`, it uses no
/// dynamic reference, and a reference that leaves it names a schema by digest.
pub fn check(schema: &Sad) -> Result<()> {
    let Some(Value::String(id)) = schema.get("$id") else {
        return err("a schema holds its digest in '$id', and this one has no such field");
    };
    if !is_said(id) {
        return err(format!(
            "the '$id' at the top of a schema is its bare digest, and this one is {id}"
        ));
    }
    let code = digest::code_of(id).unwrap_or(cesr::DIGEST);
    if digest_of(schema, code)? != *id {
        return err("the schema's '$id' is not the digest of the schema");
    }
    match schema.get("$schema") {
        None => {}
        Some(Value::String(dialect)) if dialect == DIALECT || dialect == DRAFT_07 => {}
        Some(other) => {
            return err(format!(
                "the schema states the dialect {other}, and an ACDC schema is validated as {DIALECT}, or as {DRAFT_07} where it states that"
            ))
        }
    }
    match schema.get("version") {
        None => {}
        Some(Value::String(version)) if is_version(version) => {}
        Some(other) => {
            return err(format!(
                "the schema's version is {other}, not major.minor.patch"
            ))
        }
    }
    references(&Value::Object(schema.clone())).map(|_| ())
}

/// The schema an issuer publishes: its `$id` filled with its own digest, and held to the rules
/// the specification puts on an issuer ([`check_issued`]).
pub fn issue(schema: &Sad) -> Result<Sad> {
    let made = saidify(schema)?;
    check_issued(&made)?;
    Ok(made)
}

/// Holds a schema to what its issuer must do, beyond [`check`]: its dialect is 2020-12, it states
/// a `version`, and wherever a `oneOf` offers a digest or a block, the compact variant, the digest, is first.
/// A verifier reads a schema that breaks these rules; an issuer does not publish one.
pub fn check_issued(schema: &Sad) -> Result<()> {
    check(schema)?;
    if schema.get("$schema").is_some_and(|d| d != DIALECT) {
        return err(format!(
            "a schema an issuer publishes is in the dialect {DIALECT}"
        ));
    }
    if !schema.contains_key("version") {
        return err("a schema an issuer publishes states its 'version' as major.minor.patch");
    }
    compact_first(&Value::Object(schema.clone()), "")
}

fn compact_first(schema: &Value, path: &str) -> Result<()> {
    match schema {
        Value::Array(items) => {
            for (n, item) in items.iter().enumerate() {
                compact_first(item, &format!("{path}/{n}"))?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let at = format!("{path}/{k}");
                if let ("oneOf", Value::Array(variants)) = (k.as_str(), v) {
                    let is_text =
                        |v: &Value| v.get("type").and_then(Value::as_str) == Some("string");
                    let texts = variants.iter().filter(|v| is_text(v)).count();
                    let mixed = texts > 0 && texts < variants.len();
                    if mixed && !variants.first().is_some_and(is_text) {
                        return err(format!(
                            "the compact variant is the first entry of the 'oneOf' at {at}"
                        ));
                    }
                }
                compact_first(v, &at)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether `newer` may follow `older` as a version of one schema: a new digest has a new
/// version, and `breaking` (a change an old credential would not validate against) needs a
/// higher major number.
pub fn follows(older: &Sad, newer: &Sad, breaking: bool) -> Result<()> {
    let version = |schema: &Sad| -> Result<Vec<u64>> {
        match schema.get("version") {
            Some(Value::String(v)) if is_version(v) => Ok(v
                .split('.')
                .map(|p| p.parse().unwrap_or(u64::MAX))
                .collect()),
            _ => err("a schema has a 'version' of the form major.minor.patch"),
        }
    };
    let (old, new) = (version(older)?, version(newer)?);
    if said(older)? == said(newer)? {
        return if old == new {
            Ok(())
        } else {
            err("one schema digest has one version")
        };
    }
    if new <= old {
        return err("a schema with a new digest has a higher version");
    }
    if breaking && new[0] <= old[0] {
        return err("a schema that breaks the one before it has a higher major version");
    }
    Ok(())
}

/// The schema with the compact variant taken out of every `oneOf` that offers a digest or a
/// block: what a fully disclosed credential validates against. The compact variant is the one
/// of type `string`; the specification puts it first.
pub fn without_compact(schema: &Value) -> Value {
    let mut out = strip(schema);
    // The schema section itself stays as it was: a credential in full still names its schema by
    // digest.
    if let (Some(kept), Some(slot)) = (
        schema.pointer("/properties/s"),
        out.pointer_mut("/properties/s"),
    ) {
        *slot = kept.clone();
    }
    out
}

fn strip(schema: &Value) -> Value {
    match schema {
        Value::Array(items) => Value::Array(items.iter().map(strip).collect()),
        Value::Object(map) => {
            let mut out = Sad::new();
            for (k, v) in map {
                let v = match (k.as_str(), v) {
                    ("oneOf", Value::Array(variants)) => {
                        let is_text =
                            |v: &Value| v.get("type").and_then(Value::as_str) == Some("string");
                        let full: Vec<_> = variants.iter().filter(|v| !is_text(v)).collect();
                        if full.is_empty() || full.len() == variants.len() {
                            strip(v)
                        } else {
                            Value::Array(full.into_iter().map(strip).collect())
                        }
                    }
                    _ => strip(v),
                };
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(feature = "schema")]
mod run {
    use std::collections::BTreeMap;

    use jsonschema::{Draft, Retrieve, Uri};
    use serde_json::Value;

    use super::{check, references, said_in, DRAFT_07};
    use crate::error::{err, Result};

    /// The schemas a schema refers to, gathered before validation so that nothing is fetched
    /// while it runs.
    struct Held(BTreeMap<String, Value>);

    impl Retrieve for Held {
        fn retrieve(
            &self,
            uri: &Uri<String>,
        ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
            said_in(uri.as_str())
                .and_then(|said| self.0.get(said))
                .cloned()
                .ok_or_else(|| format!("the schema {} is not held", uri.as_str()).into())
        }
    }

    /// The schema with each reference that leaves it written as the bare digest it names. The
    /// three forms of a reference name one schema, and the validator is handed one name for it.
    /// This is done after the digests were checked, on a copy.
    fn plain(schema: &Value) -> Value {
        match schema {
            Value::Array(items) => Value::Array(items.iter().map(plain).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        let v = match (k.as_str(), v) {
                            ("$ref", Value::String(target)) if !target.starts_with('#') => {
                                Value::String(said_in(target).unwrap_or(target).to_string())
                            }
                            _ => plain(v),
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    pub fn validate(
        schema: &Value,
        instance: &Value,
        resolve: &dyn Fn(&str) -> Option<Value>,
    ) -> Result<Vec<String>> {
        let mut held = BTreeMap::new();
        let mut wanted = references(schema)?;
        while let Some(said) = wanted.pop() {
            if held.contains_key(&said) {
                continue;
            }
            let Some(Value::Object(found)) = resolve(&said) else {
                return err(format!(
                    "the schema {said}, which this one refers to, is not held"
                ));
            };
            check(&found)?;
            if found.get("$id").and_then(Value::as_str) != Some(said.as_str()) {
                return err(format!(
                    "the schema handed over for {said} is another schema"
                ));
            }
            let found = Value::Object(found);
            wanted.extend(references(&found)?);
            held.insert(said, plain(&found));
        }
        // `check` held the schema to one of the two.
        let draft = match schema.get("$schema") {
            Some(Value::String(dialect)) if dialect == DRAFT_07 => Draft::Draft7,
            _ => Draft::Draft202012,
        };
        let validator = jsonschema::options()
            .with_draft(draft)
            .with_retriever(Held(held))
            .build(&plain(schema))
            .map_err(|e| crate::Error(format!("the schema is not a JSON Schema: {e}")))?;
        Ok(validator
            .iter_errors(instance)
            .map(|e| {
                let at = e.instance_path().to_string();
                if at.is_empty() {
                    format!("{e}")
                } else {
                    format!("at {at}: {e}")
                }
            })
            .collect())
    }
}

/// Validates a value against a schema, which is first held to `check`. `resolve` gives the
/// schema with a digest, for a reference to another schema. The answer lists each failure in
/// words; an empty list means the value validates.
pub fn validate_value(
    schema: &Sad,
    instance: &Value,
    resolve: &dyn Fn(&str) -> Option<Value>,
) -> Result<Vec<String>> {
    check(schema)?;
    #[cfg(feature = "schema")]
    {
        run::validate(&Value::Object(schema.clone()), instance, resolve)
    }
    #[cfg(not(feature = "schema"))]
    {
        let _ = (instance, resolve);
        err("this build leaves out JSON Schema validation (feature 'schema')")
    }
}

fn expected(schema: &Sad, credential: &Credential) -> Result<()> {
    let held = said(schema)?;
    if held != credential.schema() {
        return err(format!(
            "the credential names the schema {}, and the schema handed over is {held}",
            credential.schema()
        ));
    }
    Ok(())
}

/// Validates a credential, in whatever form it is disclosed, against its schema. The schema
/// must be the one the credential names in `s`.
pub fn validate(
    schema: &Sad,
    credential: &Credential,
    resolve: &dyn Fn(&str) -> Option<Value>,
) -> Result<Vec<String>> {
    expected(schema, credential)?;
    validate_value(schema, &Value::Object(credential.sad.clone()), resolve)
}

/// Validates a fully disclosed credential: against the schema with the compact variant of each
/// section removed, so a section still given by its digest fails. The schema section may stay
/// a digest.
pub fn validate_full(
    schema: &Sad,
    credential: &Credential,
    resolve: &dyn Fn(&str) -> Option<Value>,
) -> Result<Vec<String>> {
    expected(schema, credential)?;
    check(schema)?;
    let Value::Object(full) = without_compact(&Value::Object(schema.clone())) else {
        unreachable!("a map stays a map");
    };
    #[cfg(feature = "schema")]
    {
        run::validate(
            &Value::Object(full),
            &Value::Object(credential.sad.clone()),
            resolve,
        )
    }
    #[cfg(not(feature = "schema"))]
    {
        let _ = (full, resolve);
        err("this build leaves out JSON Schema validation (feature 'schema')")
    }
}
