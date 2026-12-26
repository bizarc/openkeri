//! The two transformations between the `did:webs` document and the `did:web` one that is
//! published as `did.json`.
//!
//! Each rewrites what names the subject and nothing else: the top-level `id` and `controller`,
//! the `controller` of every verification method that is the subject, and the one entry of
//! `alsoKnownAs` that is the other form of the subject.

use serde_json::Value;

use crate::{err, Result};

const WEBS: &str = "did:webs:";
const WEB: &str = "did:web:";

/// The `did:web` document for a `did:webs` one: what a controller publishes.
///
/// The specification allows it only where a designated aliases credential authorizes both
/// forms of the identifier, which the caller checks. It is an error where the document is not
/// a `did:webs` document, or where its `alsoKnownAs` lacks the `did:web` form of its subject.
pub fn to_web(document: &Value) -> Result<Value> {
    transform(document, WEBS, WEB)
}

/// The `did:webs` document for a published `did:web` one: what a resolver compares with the
/// document it derived. The same conditions hold, with the two forms exchanged.
pub fn to_webs(document: &Value) -> Result<Value> {
    transform(document, WEB, WEBS)
}

fn transform(document: &Value, from: &str, to: &str) -> Result<Value> {
    let name = |prefix: &str| prefix.trim_end_matches(':').to_string();
    let Some(subject) = document
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| id.starts_with(from))
    else {
        return err(format!(
            "the document's id is not a {} identifier",
            name(from)
        ));
    };
    let other = format!("{to}{}", &subject[from.len()..]);
    let subject = subject.to_string();
    let mut out = document.clone();
    let fields = out.as_object_mut().expect("it has an id");
    if fields.get("controller").and_then(Value::as_str) != Some(&subject) {
        return err("the document's controller is not its id");
    }
    fields.insert("id".into(), other.clone().into());
    fields.insert("controller".into(), other.clone().into());
    match fields.get_mut("verificationMethod") {
        Some(Value::Array(methods)) => {
            for method in methods {
                let Some(method) = method.as_object_mut() else {
                    return err("a verification method of the document is not a map");
                };
                if method.get("controller").and_then(Value::as_str) == Some(&subject) {
                    method.insert("controller".into(), other.clone().into());
                }
            }
        }
        Some(_) => return err("the document's verificationMethod is not a list"),
        None => {}
    }
    let Some(Value::Array(known)) = fields.get_mut("alsoKnownAs") else {
        return err("the document has no alsoKnownAs list");
    };
    let mut places = known
        .iter_mut()
        .filter(|entry| entry.as_str() == Some(&other));
    match (places.next(), places.next()) {
        (Some(place), None) => *place = subject.into(),
        (None, _) => {
            return err(format!(
                "the document's alsoKnownAs lacks {other}, the {} form of its id",
                name(to)
            ))
        }
        (Some(_), Some(_)) => {
            return err(format!(
                "the document's alsoKnownAs has {other} more than once"
            ))
        }
    }
    Ok(out)
}
