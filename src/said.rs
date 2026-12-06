//! Self-addressing identifiers. A SAID is the digest of the data that holds
//! it: the field is filled with 44 `#` characters, the data is serialized,
//! and the digest of those bytes replaces the placeholder. The serialization
//! is compact JSON in the fields' own order, so the order of fields is part
//! of the data. Where the data has a version string (`v`), its size field is
//! set to the serialized length first.

use serde_json::{Map, Value};

use crate::cesr;
use crate::error::{err, Result};

pub type Sad = Map<String, Value>;

const PLACEHOLDER: &str = "############################################";

/// Compact JSON in field order, as the digests and signatures cover it.
pub fn serialize(sad: &Sad) -> String {
    serde_json::to_string(sad).expect("a JSON map serializes")
}

/// A version string: the protocol (`KERI` or `ACDC`), version 1.0, JSON, and the size in bytes as six hex digits.
pub fn version_string(protocol: &str, size: usize) -> String {
    format!("{protocol}10JSON{size:06x}_")
}

/// The protocol and size a version string states.
pub fn parse_version(v: &str) -> Result<(&str, usize)> {
    let ok = v.len() == 17 && v.is_ascii() && &v[4..10] == "10JSON" && v.ends_with('_');
    let size = if ok {
        usize::from_str_radix(&v[10..16], 16).ok()
    } else {
        None
    };
    match size {
        Some(size) if matches!(&v[..4], "KERI" | "ACDC") => Ok((&v[..4], size)),
        _ => err(format!(
            "'{v}' is not a version 1.0 JSON version string of KERI or ACDC"
        )),
    }
}

/// `sad` with each field in `labels` holding the SAID, and `v`, where present, holding the size.
pub fn saidify(sad: &Sad, labels: &[&str]) -> Result<Sad> {
    let mut out = sad.clone();
    for label in labels {
        if !out.contains_key(*label) {
            return err(format!(
                "the data has no '{label}' field to hold its identifier"
            ));
        }
        out.insert((*label).to_string(), Value::String(PLACEHOLDER.into()));
    }
    if let Some(Value::String(v)) = out.get("v") {
        let protocol = v.get(..4).unwrap_or("").to_string();
        if protocol != "KERI" && protocol != "ACDC" {
            return err(format!("'{v}' does not name the KERI or ACDC protocol"));
        }
        out.insert("v".into(), Value::String(version_string(&protocol, 0)));
        let size = serialize(&out).len();
        out.insert("v".into(), Value::String(version_string(&protocol, size)));
    }
    let said = cesr::digest(serialize(&out).as_bytes());
    for label in labels {
        out.insert((*label).to_string(), Value::String(said.clone()));
    }
    Ok(out)
}

/// Whether each field in `labels` holds the SAID of `sad`, and `v`, where present, its size.
pub fn verify(sad: &Sad, labels: &[&str]) -> bool {
    matches!(saidify(sad, labels), Ok(again) if again == *sad)
}

/// A text field of `sad`.
pub fn text<'a>(sad: &'a Sad, label: &str) -> Result<&'a str> {
    match sad.get(label) {
        Some(Value::String(s)) => Ok(s),
        _ => err(format!("the field '{label}' is missing or is not text")),
    }
}

/// A list-of-text field of `sad`.
pub fn texts(sad: &Sad, label: &str) -> Result<Vec<String>> {
    let Some(Value::Array(items)) = sad.get(label) else {
        return err(format!("the field '{label}' is missing or is not a list"));
    };
    items
        .iter()
        .map(|v| match v {
            Value::String(s) => Ok(s.clone()),
            _ => err(format!(
                "the field '{label}' holds an entry that is not text"
            )),
        })
        .collect()
}

/// A hex-number field of `sad`, as sequence numbers and simple thresholds are written.
pub fn hex(sad: &Sad, label: &str) -> Result<u64> {
    let s = text(sad, label)?;
    let plain = !s.is_empty()
        && (s == "0" || !s.starts_with('0'))
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    match u64::from_str_radix(s, 16) {
        Ok(n) if plain => Ok(n),
        _ => err(format!(
            "the field '{label}' is not a lowercase hex number without leading zeros"
        )),
    }
}
