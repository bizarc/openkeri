//! Credentials (ACDC). A credential names its issuer, its schema, and the
//! registry that records whether it is issued or revoked. Its attributes are
//! a block with a digest of their own, and so are its edges, which name other
//! credentials by digest: a chain of credentials is a graph of digests.
//!
//! A credential is written in version 1 of the protocol (`ACDC10JSON...`,
//! with its registry in `ri`) or in version 2 (`ACDCCAACAAJSON...`, with a
//! message type `acm` and its registry's digest in `rd`), in JSON or, for
//! version 2, the CESR-native form. The digest of a version 2 credential is
//! made over its most compact form: each block that has a digest of its own
//! is replaced by that digest, innermost first, and the credential's digest
//! is the digest of what is left. So a credential and its compact form have
//! the same digest, and a block can be disclosed later against it.
//!
//! A credential carries no signature. Its issuer vouches for it by anchoring
//! the registry's issuance event in the issuer's key event log (`tel`), and
//! that log's events are what is signed.

use serde_json::Value;

use crate::cesr;
use crate::digest;
use crate::error::{err, Result};
use crate::event::Format;
use crate::native;
use crate::said::{self, Kind, Sad, Version};

#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    pub sad: Sad,
    pub raw: String,
}

/// What a credential is made from.
#[derive(Debug, Clone, Default)]
pub struct Terms {
    pub issuer: String,
    pub schema: String,
    /// The registry that records issuance and revocation.
    pub registry: Option<String>,
    /// The identifier the credential is issued to.
    pub recipient: Option<String>,
    /// A nonce that makes the digests unguessable from the attributes, for a private credential.
    pub nonce: Option<String>,
    /// When the attributes were stated, as an ISO 8601 date and time.
    pub dt: String,
    /// The attributes, in the order they are to be written.
    pub data: Sad,
    /// The edges block: a map of names to `{ "n": <credential digest>, "s": <schema> }`. A `d` field is filled with the block's digest.
    pub edges: Option<Value>,
    /// The rules block. A `d` field is filled with the block's digest.
    pub rules: Option<Value>,
}

/// One edge: the name it has in its credential, and the credential it points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub name: String,
    pub said: String,
    pub schema: Option<String>,
    /// The operators the edge states in `o`, in order; none when it states none.
    pub operators: Vec<String>,
}

/// The fields of an edge block that are not edges: its digest, its nonce, its operator and its weight.
const RESERVED: [&str; 4] = ["d", "u", "o", "w"];

/// The operators a field `o` holds: one as text, or several as a list.
fn operators(block: &Value) -> Vec<String> {
    match block.get("o") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(many)) => many
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

/// A block with its own digest filled in, where it has a `d` field.
fn block(value: &Value) -> Result<Value> {
    match value {
        Value::Object(map) if map.contains_key("d") => {
            Ok(Value::Object(said::saidify(map, &["d"])?))
        }
        other => Ok(other.clone()),
    }
}

fn block_holds(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Object(map)) if map.contains_key("d") => said::verify(map, &["d"]),
        _ => true,
    }
}

/// The digest of a block in a message of the given kind, made with the algorithm that `code`
/// names, over the block with its digest field (`d`, or `$id` in a schema) filled with `#`.
fn block_said(kind: Kind, block: &Sad, label: &str, code: &str) -> Result<String> {
    let mut filled = block.clone();
    filled.insert(
        label.to_string(),
        Value::String("#".repeat(cesr::full_size(code)?)),
    );
    let bytes = match kind {
        Kind::Cesr if label == "$id" => native::schema_map(&filled)?.into_bytes(),
        kind => said::serialize_as(kind, &filled)?,
    };
    digest::digest(code, &bytes)
}

/// A value in two forms: expanded, with the digest of every block that has one filled in, and
/// most compact, with every such block replaced by its digest. A block's digest is made over the
/// block with the blocks inside it already compact. With `check`, a digest a block already holds
/// must be the one computed.
fn compact(kind: Kind, value: &Value, label: &str, check: bool) -> Result<(Value, Value)> {
    match value {
        Value::Array(items) => {
            let both = items
                .iter()
                .map(|item| compact(kind, item, "d", check))
                .collect::<Result<Vec<_>>>()?;
            let (expanded, compacted) = both.into_iter().unzip();
            Ok((Value::Array(expanded), Value::Array(compacted)))
        }
        Value::Object(map) => {
            let mut expanded = Sad::new();
            let mut compacted = Sad::new();
            for (k, v) in map {
                let (e, c) = compact(kind, v, "d", check)?;
                expanded.insert(k.clone(), e);
                compacted.insert(k.clone(), c);
            }
            let Some(held) = map.get(label) else {
                return Ok((Value::Object(expanded), Value::Object(compacted)));
            };
            let held = held.as_str().unwrap_or("");
            let code = digest::code_of(held).unwrap_or(cesr::DIGEST);
            let said = block_said(kind, &compacted, label, code)?;
            if check && held != said {
                return err(format!(
                    "a block holds the digest {held}, and the digest of its most compact form is {said}"
                ));
            }
            expanded.insert(label.to_string(), Value::String(said.clone()));
            Ok((Value::Object(expanded), Value::String(said)))
        }
        other => Ok((other.clone(), other.clone())),
    }
}

/// The digest field of a top-level section: `$id` in a schema, `d` in the others.
fn section_label(section: &str) -> &'static str {
    if section == "s" {
        "$id"
    } else {
        "d"
    }
}

/// A version 2 credential and its most compact form, from fields whose digests are still to be
/// made (or, with `check`, to be held to).
fn version_2(fields: &Sad, kind: Kind, check: bool) -> Result<(Sad, Sad)> {
    let mut expanded = Sad::new();
    let mut compacted = Sad::new();
    for (k, v) in fields {
        let (e, c) = match k.as_str() {
            "s" | "a" | "e" | "r" => compact(kind, v, section_label(k), check)?,
            _ => (v.clone(), v.clone()),
        };
        expanded.insert(k.clone(), e);
        compacted.insert(k.clone(), c);
    }
    let held = fields.get("d").and_then(Value::as_str).unwrap_or("");
    let code = digest::code_of(held).unwrap_or(cesr::DIGEST);
    let compacted = said::saidify_in(kind, &compacted, &["d"], code)?;
    expanded.insert("d".into(), compacted["d"].clone());
    let mut version = Version::parse(said::text(&expanded, "v")?)?;
    version.size = said::serialize_as(kind, &expanded)?.len();
    expanded.insert("v".into(), Value::String(version.text()?));
    Ok((expanded, compacted))
}

fn as_text(kind: Kind, sad: &Sad) -> Result<String> {
    String::from_utf8(said::serialize_as(kind, sad)?)
        .or_else(|_| err("a credential is written in JSON or in the CESR-native form"))
}

pub fn credential(terms: &Terms) -> Result<Credential> {
    credential_as(terms, Format::V1)
}

/// A credential in the given protocol version and kind: JSON, or the CESR-native form for
/// version 2. A version 2 credential states its message type `acm`, names its registry by digest
/// in `rd`, holds `dt` in its attributes only where one is given, and has the digest of its most
/// compact form.
pub fn credential_as(terms: &Terms, format: Format) -> Result<Credential> {
    if !matches!(format.kind, Kind::Json | Kind::Cesr) {
        return err("a credential is written in JSON or in the CESR-native form");
    }
    if format.version == 1 {
        return version_1(terms);
    }
    let text = |s: &str| Value::String(s.to_string());
    let mut subject = Sad::new();
    subject.insert("d".into(), text(""));
    if let Some(nonce) = &terms.nonce {
        subject.insert("u".into(), text(nonce));
    }
    if let Some(recipient) = &terms.recipient {
        subject.insert("i".into(), text(recipient));
    }
    if !terms.dt.is_empty() {
        subject.insert("dt".into(), text(&terms.dt));
    }
    for (k, v) in &terms.data {
        if k != "d" {
            subject.insert(k.clone(), v.clone());
        }
    }
    let mut sad = Sad::new();
    sad.insert("v".into(), text(&format.version_string("ACDC")?));
    sad.insert("t".into(), text("acm"));
    sad.insert("d".into(), text(""));
    if let Some(nonce) = &terms.nonce {
        sad.insert("u".into(), text(nonce));
    }
    sad.insert("i".into(), text(&terms.issuer));
    if let Some(registry) = &terms.registry {
        sad.insert("rd".into(), text(registry));
    }
    sad.insert("s".into(), text(&terms.schema));
    sad.insert("a".into(), Value::Object(subject));
    if let Some(edges) = &terms.edges {
        sad.insert("e".into(), edges.clone());
    }
    if let Some(rules) = &terms.rules {
        sad.insert("r".into(), rules.clone());
    }
    let (sad, _) = version_2(&sad, format.kind, false)?;
    Ok(Credential {
        raw: as_text(format.kind, &sad)?,
        sad,
    })
}

fn version_1(terms: &Terms) -> Result<Credential> {
    let text = |s: &str| Value::String(s.to_string());
    let mut subject = Sad::new();
    subject.insert("d".into(), text(""));
    if let Some(nonce) = &terms.nonce {
        subject.insert("u".into(), text(nonce));
    }
    if let Some(recipient) = &terms.recipient {
        subject.insert("i".into(), text(recipient));
    }
    subject.insert("dt".into(), text(&terms.dt));
    for (k, v) in &terms.data {
        if k != "d" {
            subject.insert(k.clone(), v.clone());
        }
    }
    let mut sad = Sad::new();
    sad.insert("v".into(), text(&said::version_string("ACDC", 0)));
    sad.insert("d".into(), text(""));
    if let Some(nonce) = &terms.nonce {
        sad.insert("u".into(), text(nonce));
    }
    sad.insert("i".into(), text(&terms.issuer));
    if let Some(registry) = &terms.registry {
        sad.insert("ri".into(), text(registry));
    }
    sad.insert("s".into(), text(&terms.schema));
    sad.insert("a".into(), Value::Object(said::saidify(&subject, &["d"])?));
    if let Some(edges) = &terms.edges {
        sad.insert("e".into(), block(edges)?);
    }
    if let Some(rules) = &terms.rules {
        sad.insert("r".into(), block(rules)?);
    }
    let sad = said::saidify(&sad, &["d"])?;
    Ok(Credential {
        raw: said::serialize(&sad),
        sad,
    })
}

impl Credential {
    /// A credential from its bytes, in JSON or in the CESR-native form. Its digest, and the digest
    /// of each block that has one, must hold.
    pub fn parse(raw: &str) -> Result<Self> {
        let kind = if raw.starts_with('-') {
            Kind::Cesr
        } else {
            Kind::Json
        };
        let sad = said::deserialize(kind, raw.as_bytes())?;
        let version = Version::parse(said::text(&sad, "v")?)?;
        if Format::of(&version)?.version == 2 {
            return Self::parse_version_2(sad, &version, kind, raw);
        }
        let (protocol, size) = said::parse_version(said::text(&sad, "v")?)?;
        if protocol != "ACDC" || size != raw.len() || said::serialize(&sad) != raw {
            return err(
                "the credential's bytes are not its compact serialization at the stated size",
            );
        }
        if !said::verify(&sad, &["d"]) {
            return err("the credential's digest is not the digest of the credential");
        }
        for label in ["a", "e", "r"] {
            if !block_holds(sad.get(label)) {
                return err(format!(
                    "the digest of the credential's '{label}' block is not the digest of the block"
                ));
            }
        }
        said::text(&sad, "i")?;
        said::text(&sad, "s")?;
        Ok(Self {
            sad,
            raw: raw.to_string(),
        })
    }

    fn parse_version_2(sad: Sad, version: &Version, kind: Kind, raw: &str) -> Result<Self> {
        if version.protocol != "ACDC" || version.kind != kind {
            return err(
                "the credential's version string does not say ACDC in the kind it is written in",
            );
        }
        let mut order = native::ACDC_FIELDS.iter();
        for label in sad.keys() {
            if !order.any(|field| field == label) {
                return err(format!(
                    "the top-level fields of a credential are {}, in that order where present, and this one has {}",
                    native::ACDC_FIELDS.join(" "),
                    sad.keys().map(String::as_str).collect::<Vec<_>>().join(" ")
                ));
            }
        }
        match sad.get("t").and_then(Value::as_str) {
            None | Some("acm") => {}
            Some(ilk) => match native::acdc_fixed_fields(ilk) {
                Some(fields) if sad.keys().map(String::as_str).eq(fields.iter().copied()) => {}
                Some(fields) => {
                    return err(format!(
                        "the fields of an '{ilk}' credential are {}, all present and in that order",
                        fields.join(" ")
                    ))
                }
                None => {
                    return err(format!(
                        "a message of type '{ilk}' is not a credential this crate reads: acm, act or acg"
                    ))
                }
            },
        }
        if sad.contains_key("a") && sad.contains_key("A") {
            return err("a credential has an attribute section or an aggregate section, not both");
        }
        said::text(&sad, "i")?;
        if !matches!(sad.get("s"), Some(Value::String(_) | Value::Object(_))) {
            return err("the credential has no schema");
        }
        if version.size != raw.len() || as_text(kind, &sad)? != raw {
            return err(
                "the credential's bytes are not its compact serialization at the stated size",
            );
        }
        let (again, _) = version_2(&sad, kind, true)?;
        if again != sad {
            return err("the credential's digest is not the digest of its most compact form");
        }
        Ok(Self {
            sad,
            raw: raw.to_string(),
        })
    }

    /// The most compact form of a version 2 credential: each section that is a block with a
    /// digest of its own, replaced by that digest. It has the digest of the credential.
    pub fn compact(&self) -> Result<Self> {
        let version = Version::parse(said::text(&self.sad, "v")?)?;
        if Format::of(&version)?.version != 2 {
            return err("a version 1 credential has no most compact form with the same digest");
        }
        let (_, compacted) = version_2(&self.sad, version.kind, true)?;
        Ok(Self {
            raw: as_text(version.kind, &compacted)?,
            sad: compacted,
        })
    }

    /// The same version 2 credential as a message with fixed fields: type `act`, or `acg` where it
    /// has an aggregate section. Every field is present: a nonce or registry it does not have is
    /// empty text, and an edge or rule section it does not have is an empty block. Its digest is
    /// its own, since the fields differ.
    pub fn fixed(&self) -> Result<Self> {
        let version = Version::parse(said::text(&self.sad, "v")?)?;
        if Format::of(&version)?.version != 2 {
            return err("only a version 2 credential has a form with fixed fields");
        }
        let ilk = if self.sad.contains_key("A") {
            "acg"
        } else {
            "act"
        };
        let fields = native::acdc_fixed_fields(ilk).expect("a fixed type");
        let mut sad = Sad::new();
        for field in fields {
            let value = match (*field, self.sad.get(*field)) {
                ("t", _) => Value::String(ilk.into()),
                ("d", _) => Value::String(String::new()),
                (_, Some(held)) => held.clone(),
                ("u" | "rd", None) => Value::String(String::new()),
                ("e" | "r", None) => Value::Object(Sad::new()),
                (other, None) => return err(format!("the credential has no '{other}' section")),
            };
            sad.insert((*field).to_string(), value);
        }
        let (sad, _) = version_2(&sad, version.kind, true)?;
        Ok(Self {
            raw: as_text(version.kind, &sad)?,
            sad,
        })
    }

    pub fn said(&self) -> &str {
        self.sad.get("d").and_then(Value::as_str).unwrap_or("")
    }

    pub fn issuer(&self) -> &str {
        self.sad.get("i").and_then(Value::as_str).unwrap_or("")
    }

    /// The registry that records the credential's state: `ri` in version 1, `rd` in version 2.
    pub fn registry(&self) -> Option<&str> {
        ["ri", "rd"]
            .iter()
            .find_map(|label| self.sad.get(*label).and_then(Value::as_str))
            .filter(|held| !held.is_empty())
    }

    /// The schema's digest, whether the credential holds it or holds the schema itself.
    pub fn schema(&self) -> &str {
        match self.sad.get("s") {
            Some(Value::String(said)) => said,
            Some(Value::Object(schema)) => schema.get("$id").and_then(Value::as_str).unwrap_or(""),
            _ => "",
        }
    }

    pub fn attributes(&self) -> Option<&Sad> {
        self.sad.get("a").and_then(Value::as_object)
    }

    /// The identifier the credential is issued to, where it names one.
    pub fn recipient(&self) -> Option<&str> {
        self.attributes()?.get("i")?.as_str()
    }

    /// The credentials this one points to. An edge is an entry of the `e` block that is a block
    /// carrying a digest in `n`. What else the block holds is in `unread_edges`.
    pub fn edges(&self) -> Vec<Edge> {
        let Some(Value::Object(block)) = self.sad.get("e") else {
            return vec![];
        };
        block
            .iter()
            .filter(|(name, _)| !RESERVED.contains(&name.as_str()))
            .filter_map(|(name, v)| {
                let said = v.as_object()?.get("n")?.as_str()?.to_string();
                let schema = v.get("s").and_then(Value::as_str).map(str::to_string);
                Some(Edge {
                    name: name.clone(),
                    said,
                    schema,
                    operators: operators(v),
                })
            })
            .collect()
    }

    /// What the edges block holds that this crate does not read, each in words: the block given
    /// other than as a map, an edge given as text, a nested group, and a rule for the group other
    /// than "every edge must hold". A verifier reports these; it does not pass over them.
    pub fn unread_edges(&self) -> Vec<String> {
        let block = match self.sad.get("e") {
            None => return vec![],
            Some(Value::Object(block)) => block,
            Some(_) => {
                return vec![
                    "The edges block is not written as a map of edges, which this crate does not read, so the credentials it names are not followed."
                        .to_string(),
                ]
            }
        };
        let mut out = Vec::new();
        for operator in operators(&Value::Object(block.clone())) {
            if operator != "AND" {
                out.push(format!(
                    "The edges block states the operator '{operator}', which this crate does not apply."
                ));
            }
        }
        for (name, v) in block {
            if RESERVED.contains(&name.as_str()) {
                continue;
            }
            let read = v
                .as_object()
                .is_some_and(|e| e.get("n").is_some_and(Value::is_string));
            if !read {
                let form = if v.is_object() {
                    "a nested group"
                } else {
                    "text in place of a block"
                };
                out.push(format!(
                    "The edge '{name}' is written as {form}, which this crate does not read, so the credential it names is not followed."
                ));
            }
        }
        out
    }
}
