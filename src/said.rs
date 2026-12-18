//! Self-addressing identifiers. A SAID is the digest of the data that holds
//! it: the field is filled with 44 `#` characters, the data is serialized,
//! and the digest of those bytes replaces the placeholder. The serialization
//! keeps the fields' own order, so the order of fields is part of the data:
//! compact JSON, or CBOR or MessagePack where the data's version string
//! (`v`) says so, or the CESR-native form (`native`). Where the data has a
//! version string, its size field is set to the serialized length first.

use serde_json::{Map, Value};

use crate::cesr;
use crate::digest;
use crate::error::{err, Result};

pub type Sad = Map<String, Value>;

const PLACEHOLDER: &str = "############################################";

/// How a field map is serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Json,
    Cbor,
    Mgpk,
    /// CESR-native: a count code group, with no version string in its bytes.
    Cesr,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Json => "JSON",
            Kind::Cbor => "CBOR",
            Kind::Mgpk => "MGPK",
            Kind::Cesr => "CESR",
        }
    }

    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "JSON" => Kind::Json,
            "CBOR" => Kind::Cbor,
            "MGPK" => Kind::Mgpk,
            "CESR" => Kind::Cesr,
            _ => return None,
        })
    }
}

/// A version string, the first field of a field map in a stream. It comes in two forms. Version 1:
/// `PPPPvvKKKKllllll_`, 17 characters, with the protocol version as two hex digits and the size as
/// six. Version 2: `PPPPMmmGggKKKKBBBB.`, 19 characters, with the protocol version, the version of
/// the code table (`genus`) and the size in base 64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub protocol: String,
    pub major: u8,
    pub minor: u16,
    /// The version of the CESR code table. A version 1 string has none.
    pub genus: Option<(u8, u16)>,
    pub kind: Kind,
    pub size: usize,
}

impl Version {
    /// Version 1.0 of a protocol, in the version 1 form.
    pub fn v1(protocol: &str, kind: Kind, size: usize) -> Self {
        Self {
            protocol: protocol.into(),
            major: 1,
            minor: 0,
            genus: None,
            kind,
            size,
        }
    }

    pub fn parse(v: &str) -> Result<Self> {
        let bad = || {
            crate::Error(format!(
                "'{v}' is not a version string: 17 characters ending in '_', or 19 ending in '.'"
            ))
        };
        if !v.is_ascii() {
            return Err(bad());
        }
        let b = v.as_bytes();
        let upper = |part: &[u8]| part.iter().all(u8::is_ascii_uppercase);
        let hex = |part: &str| {
            let plain = part
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            u32::from_str_radix(part, 16).ok().filter(|_| plain)
        };
        let (protocol, major, minor, genus, kind, size) = match (b.len(), b.last()) {
            (17, Some(b'_')) if upper(&b[..4]) && upper(&b[6..10]) => (
                &v[..4],
                hex(&v[4..5]).ok_or_else(bad)? as u8,
                hex(&v[5..6]).ok_or_else(bad)? as u16,
                None,
                &v[6..10],
                hex(&v[10..16]).ok_or_else(bad)? as usize,
            ),
            (19, Some(b'.')) if upper(&b[..4]) && upper(&b[10..14]) => {
                let n = |part: &str| cesr::b64_to_int(part).map_err(|_| bad());
                (
                    &v[..4],
                    n(&v[4..5])? as u8,
                    n(&v[5..7])? as u16,
                    Some((n(&v[7..8])? as u8, n(&v[8..10])? as u16)),
                    &v[10..14],
                    n(&v[14..18])? as usize,
                )
            }
            _ => return Err(bad()),
        };
        let Some(kind) = Kind::named(kind) else {
            return err(format!(
                "'{kind}' is not a serialization kind: JSON, CBOR, MGPK or CESR"
            ));
        };
        Ok(Self {
            protocol: protocol.into(),
            major,
            minor,
            genus,
            kind,
            size,
        })
    }

    pub fn text(&self) -> Result<String> {
        let Version {
            protocol,
            major,
            minor,
            ..
        } = self;
        let kind = self.kind.name();
        if self.size >= 1 << 24 {
            return err("a field map in a stream is at most 16,777,215 bytes");
        }
        match self.genus {
            None if *major < 16 && *minor < 16 => Ok(format!(
                "{protocol}{major:x}{minor:x}{kind}{:06x}_",
                self.size
            )),
            None => err("a version 1 string holds a major and a minor version below 16"),
            Some((genus_major, genus_minor)) => {
                let n = cesr::int_to_b64;
                Ok(format!(
                    "{protocol}{}{}{}{}{kind}{}.",
                    n(*major as u64, 1)?,
                    n(*minor as u64, 2)?,
                    n(genus_major as u64, 1)?,
                    n(genus_minor as u64, 2)?,
                    n(self.size as u64, 4)?
                ))
            }
        }
    }

    /// The version string at the head of `bytes`, where one is there.
    pub fn at(bytes: &[u8]) -> Option<Self> {
        [19, 17].into_iter().find_map(|size| {
            let text = std::str::from_utf8(bytes.get(..size)?).ok()?;
            Self::parse(text).ok()
        })
    }
}

/// Compact JSON in field order, as the digests and signatures cover it.
pub fn serialize(sad: &Sad) -> String {
    serde_json::to_string(sad).expect("a JSON map serializes")
}

/// A field map in the given kind, in field order.
pub fn serialize_as(kind: Kind, sad: &Sad) -> Result<Vec<u8>> {
    match kind {
        Kind::Json => Ok(serialize(sad).into_bytes()),
        #[cfg(feature = "cbor")]
        Kind::Cbor => {
            let mut out = Vec::new();
            ciborium::into_writer(sad, &mut out)
                .or_else(|e| err(format!("the map does not serialize as CBOR: {e}")))?;
            Ok(out)
        }
        #[cfg(feature = "msgpack")]
        Kind::Mgpk => rmp_serde::to_vec(sad)
            .or_else(|e| err(format!("the map does not serialize as MessagePack: {e}"))),
        Kind::Cesr if sad.contains_key("v") => Ok(crate::native::write(sad)?.into_bytes()),
        Kind::Cesr => Ok(crate::native::map(sad)?.into_bytes()),
        #[allow(unreachable_patterns)]
        other => err(format!(
            "a field map is not written as {} in this build",
            other.name()
        )),
    }
}

/// Any value in the given kind: a list as well as a field map.
pub fn serialize_value(kind: Kind, value: &Value) -> Result<Vec<u8>> {
    match (kind, value) {
        (_, Value::Object(sad)) => serialize_as(kind, sad),
        (Kind::Json, _) => Ok(serde_json::to_vec(value).expect("a JSON value serializes")),
        #[cfg(feature = "cbor")]
        (Kind::Cbor, _) => {
            let mut out = Vec::new();
            ciborium::into_writer(value, &mut out)
                .or_else(|e| err(format!("the value does not serialize as CBOR: {e}")))?;
            Ok(out)
        }
        #[cfg(feature = "msgpack")]
        (Kind::Mgpk, _) => rmp_serde::to_vec(value)
            .or_else(|e| err(format!("the value does not serialize as MessagePack: {e}"))),
        (Kind::Cesr, _) => Ok(crate::native::value(value)?.into_bytes()),
        #[allow(unreachable_patterns)]
        (other, _) => err(format!(
            "a value is not written as {} in this build",
            other.name()
        )),
    }
}

/// The field map that `bytes` hold in the given kind.
pub fn deserialize(kind: Kind, bytes: &[u8]) -> Result<Sad> {
    match kind {
        Kind::Json => serde_json::from_slice(bytes)
            .or_else(|e| err(format!("the bytes are not a JSON map: {e}"))),
        #[cfg(feature = "cbor")]
        Kind::Cbor => ciborium::from_reader(bytes).or_else(|e| {
            err(format!(
                "the bytes are not a CBOR map with text labels: {e}"
            ))
        }),
        #[cfg(feature = "msgpack")]
        Kind::Mgpk => {
            // Nested no deeper than serde_json reads JSON. rmp-serde's own bound, 1024, is
            // deeper than the stack of a thread holds, and a map nested that deep overflows it.
            let mut reader = rmp_serde::Deserializer::from_read_ref(bytes);
            reader.set_max_depth(128);
            serde::Deserialize::deserialize(&mut reader).or_else(|e| {
                err(format!(
                    "the bytes are not a MessagePack map with text labels: {e}"
                ))
            })
        }
        Kind::Cesr => crate::native::read(bytes),
        #[allow(unreachable_patterns)]
        other => err(format!(
            "a field map is not read as {} in this build",
            other.name()
        )),
    }
}

/// The kind a field map states in its version string: JSON where it has none.
pub fn kind_of(sad: &Sad) -> Result<Kind> {
    match sad.get("v") {
        Some(Value::String(v)) => Ok(Version::parse(v)?.kind),
        _ => Ok(Kind::Json),
    }
}

/// The bytes of a field map in the kind its version string states.
pub fn bytes_of(sad: &Sad) -> Result<Vec<u8>> {
    serialize_as(kind_of(sad)?, sad)
}

/// A version 1.0 JSON version string: the protocol (`KERI` or `ACDC`) and the size in bytes as six hex digits.
pub fn version_string(protocol: &str, size: usize) -> String {
    format!("{protocol}10JSON{size:06x}_")
}

/// The protocol and size a version string states.
pub fn parse_version(v: &str) -> Result<(&str, usize)> {
    let version = Version::parse(v)?;
    if !matches!(version.protocol.as_str(), "KERI" | "ACDC") {
        return err(format!("'{v}' does not name the KERI or ACDC protocol"));
    }
    Ok((&v[..4], version.size))
}

/// `sad` with each field in `labels` holding the SAID, and `v`, where present, holding the size.
/// The bytes digested are in the kind the version string states.
pub fn saidify(sad: &Sad, labels: &[&str]) -> Result<Sad> {
    saidify_as(sad, labels, cesr::DIGEST)
}

/// As [`saidify`], with the digest algorithm that `code` names.
pub fn saidify_as(sad: &Sad, labels: &[&str], code: &str) -> Result<Sad> {
    saidify_in(kind_of(sad)?, sad, labels, code)
}

/// As [`saidify_as`], for a block with no version string of its own: `kind` is the serialization
/// of the message that holds it. Where the block has a version string, `kind` must be the one it
/// states.
pub fn saidify_in(kind: Kind, sad: &Sad, labels: &[&str], code: &str) -> Result<Sad> {
    let placeholder = "#".repeat(cesr::full_size(code)?);
    let mut out = sad.clone();
    for label in labels {
        if !out.contains_key(*label) {
            return err(format!(
                "the data has no '{label}' field to hold its identifier"
            ));
        }
        out.insert((*label).to_string(), Value::String(placeholder.clone()));
    }
    if let Some(Value::String(v)) = out.get("v") {
        let mut version = Version::parse(v)?;
        if !matches!(version.protocol.as_str(), "KERI" | "ACDC") {
            return err(format!("'{v}' does not name the KERI or ACDC protocol"));
        }
        if version.kind != kind {
            return err("the version string names another serialization kind");
        }
        // The version string is the same length whatever size it states, so one pass sizes the map.
        version.size = serialize_as(kind, &out)?.len();
        out.insert("v".into(), Value::String(version.text()?));
    }
    let said = digest::digest(code, &serialize_as(kind, &out)?)?;
    for label in labels {
        out.insert((*label).to_string(), Value::String(said.clone()));
    }
    Ok(out)
}

/// `text` with the 44 characters from `at` replaced by the SAID of the text: the digest of the text
/// with `#` characters in that place. This is a SAID in a serialization that is not a field map.
pub fn saidify_text(text: &str, at: usize) -> Result<String> {
    if !text.is_ascii() || text.len() < at + PLACEHOLDER.len() {
        return err("the text has no 44 characters at that place to hold its identifier");
    }
    let after = &text[at + PLACEHOLDER.len()..];
    let said = cesr::digest(format!("{}{PLACEHOLDER}{after}", &text[..at]).as_bytes());
    Ok(format!("{}{said}{after}", &text[..at]))
}

/// Whether each field in `labels` holds the SAID of `sad`, and `v`, where present, its size. The
/// digest is made with the algorithm that the code of the SAID in the data names.
pub fn verify(sad: &Sad, labels: &[&str]) -> bool {
    kind_of(sad).is_ok_and(|kind| verify_in(kind, sad, labels))
}

/// As [`verify`], for a block inside a message of the given kind.
pub fn verify_in(kind: Kind, sad: &Sad, labels: &[&str]) -> bool {
    let held = labels
        .first()
        .and_then(|l| sad.get(*l))
        .and_then(Value::as_str);
    let Some(code) = held.and_then(digest::code_of) else {
        return false;
    };
    matches!(saidify_in(kind, sad, labels, code), Ok(again) if again == *sad)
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

/// A hex-number field of `sad`, as sequence numbers and simple thresholds are written: at most
/// 128 bits.
pub fn hex(sad: &Sad, label: &str) -> Result<u128> {
    let s = text(sad, label)?;
    let plain = !s.is_empty()
        && (s == "0" || !s.starts_with('0'))
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    match u128::from_str_radix(s, 16) {
        Ok(n) if plain => Ok(n),
        _ => err(format!(
            "the field '{label}' is not a lowercase hex number without leading zeros"
        )),
    }
}

/// A count field of `sad`, such as a backer threshold: hex text, as the specification writes
/// it, or a JSON whole number. keripy reads both, and Signify-TS 0.4.1, the client GLEIF
/// recommends with KERIA 0.4.4, writes `bt` in a rotation as a number.
pub fn count(sad: &Sad, label: &str) -> Result<u128> {
    match sad.get(label) {
        Some(Value::Number(n)) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| crate::Error(format!("the field '{label}' is not a whole number"))),
        _ => hex(sad, label),
    }
}
