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
//! a seal in the issuer's key event log, and that log's events are what is
//! signed: a seal of a registry event (`registry`, or `tel` for version 1),
//! or, with no registry, a seal of the credential's own digest.
//!
//! A version 2 credential is disclosed by degrees, all against one digest:
//!
//! | form | what it holds | made by |
//! |---|---|---|
//! | most compact | each section as its digest | `compact` |
//! | partly disclosed | the blocks asked for, every other block as its digest | `disclose` |
//! | selectively disclosed | an aggregate section `A` with some blocks in full and the others as digests | `disclose` with `A.<n>` |
//! | expanded later | a compact form with blocks handed over beside it | `expand`, or a section message through `Section` |
//! | metadata | an empty top-level `u` and no attributes; its digest is its own | `metadata` |
//!
//! The edge section is a tree: a group holds edges and other groups, and
//! says how their validity combines (`AND`, `OR`, `NAND`, `NOR`, `AVG`,
//! `WAVG`). An edge names another credential by digest and may state `I2I`,
//! `NI2I`, `DI2I` and `NOT`. The rule section is a tree of legal clauses.

use serde_json::Value;

use crate::cesr;
use crate::digest;
use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::Log;
use crate::merkle;
use crate::native;
use crate::routed::{self, Checked};
use crate::said::{self, Kind, Sad, Version};

#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    pub sad: Sad,
    /// The credential's bytes, in the kind its version string states.
    pub raw: Vec<u8>,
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
    /// The blocks of an aggregate section `A`, for a version 2 credential whose attributes are
    /// disclosed one block at a time. Each block is a map; its `d` is made here. With this, the
    /// credential has no attribute section, and `recipient`, `dt` and `data` are not written.
    pub aggregate: Option<Vec<Value>>,
    /// Makes the identifier of the aggregate section the root of a Merkle tree
    /// ([`crate::merkle`]) of its blocks' digests, in the place of the digest of their list. A
    /// block is then shown to be in the section by a proof, without the other blocks' digests.
    pub aggregate_tree: bool,
    /// The nonce of the attribute section, where it differs from the top-level one. Without it
    /// the attribute section holds `nonce`.
    pub attribute_nonce: Option<String>,
}

/// One edge: the name it has in its credential, and the credential it points to.
#[derive(Debug, Clone, PartialEq)]
pub struct Edge {
    pub name: String,
    /// The digest of the credential the edge points to: its `n`.
    pub said: String,
    pub schema: Option<String>,
    /// The operators the edge states in `o`, in order; none when it states none.
    pub operators: Vec<String>,
    /// The weight the edge states in `w`.
    pub weight: Option<f64>,
    /// The digest of the edge block itself, where it has a `d`.
    pub block: Option<String>,
    /// The fields of the edge block beyond the reserved ones, in order: what the edge's schema
    /// adds, such as a reference into the credential it points to ([`Credential::at`]).
    pub properties: Sad,
}

/// A group of edges: how the validity of its members combines.
#[derive(Debug, Clone, PartialEq)]
pub struct EdgeGroup {
    /// The label the group has in the group that holds it; empty for the edge section itself.
    pub name: String,
    pub said: Option<String>,
    /// `AND`, `OR`, `NAND`, `NOR`, `AVG` or `WAVG`; `AND` when the group states none.
    pub operator: String,
    pub weight: Option<f64>,
    pub members: Vec<EdgeNode>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EdgeNode {
    Edge(Edge),
    Group(EdgeGroup),
    /// A member written as one digest. It is the digest of a credential (an edge with only `n`,
    /// written short) or the digest of an edge block that is not disclosed; the schema says
    /// which, and a verifier that holds a credential with this digest reads it as the first.
    Compact {
        name: String,
        said: String,
    },
}

impl EdgeNode {
    pub fn name(&self) -> &str {
        match self {
            EdgeNode::Edge(e) => &e.name,
            EdgeNode::Group(g) => &g.name,
            EdgeNode::Compact { name, .. } => name,
        }
    }

    pub fn weight(&self) -> Option<f64> {
        match self {
            EdgeNode::Edge(e) => e.weight,
            EdgeNode::Group(g) => g.weight,
            EdgeNode::Compact { .. } => None,
        }
    }
}

impl EdgeGroup {
    /// Every edge in the group and the groups inside it, in order. A member written as one
    /// digest is read as an edge to the credential with that digest.
    pub fn edges(&self) -> Vec<Edge> {
        let mut out = Vec::new();
        for member in &self.members {
            match member {
                EdgeNode::Edge(edge) => out.push(edge.clone()),
                EdgeNode::Group(group) => out.extend(group.edges()),
                EdgeNode::Compact { name, said } => out.push(Edge {
                    name: name.clone(),
                    said: said.clone(),
                    schema: None,
                    operators: vec![],
                    weight: None,
                    block: None,
                    properties: Sad::new(),
                }),
            }
        }
        out
    }

    /// The average the group's operator asks for, over one value per member in member order:
    /// the plain mean for `AVG`, and the mean weighted by each member's `w` for `WAVG`. Which
    /// property of the far credentials is averaged is for the schema or the governance
    /// framework to say, so the caller supplies the values.
    pub fn average(&self, values: &[f64]) -> Result<f64> {
        if values.len() != self.members.len() || values.is_empty() {
            return err("an average takes one value for each member of the group");
        }
        match self.operator.as_str() {
            "AVG" => Ok(values.iter().sum::<f64>() / values.len() as f64),
            "WAVG" => {
                let weights = self
                    .members
                    .iter()
                    .map(|m| {
                        m.weight().ok_or_else(|| {
                            crate::Error(format!(
                                "the member '{}' of a weighted group has no weight 'w'",
                                m.name()
                            ))
                        })
                    })
                    .collect::<Result<Vec<f64>>>()?;
                let total: f64 = weights.iter().sum();
                if total == 0.0 {
                    return err("the weights of the group add up to zero");
                }
                Ok(values.iter().zip(&weights).map(|(v, w)| v * w).sum::<f64>() / total)
            }
            other => err(format!(
                "the group's operator is '{other}', which averages nothing"
            )),
        }
    }

    /// The average the group's operator asks for, of one property of the credentials its
    /// members point to. `reference` names the property inside each far credential, as a JSON
    /// Pointer or a SAD path ([`Credential::at`]); the schema or the governance framework says
    /// which property that is. `far` gives the credential with a digest. A member that is a
    /// group gives its own average. A credential that is not held, or does not disclose a
    /// number there, is an error: an average over some of the members is not the group's.
    pub fn average_of<'a>(
        &self,
        reference: &str,
        far: &impl Fn(&str) -> Option<&'a Credential>,
    ) -> Result<f64> {
        let one = |name: &str, said: &str| -> Result<f64> {
            let Some(credential) = far(said) else {
                return err(format!(
                    "the credential {said} that the edge '{name}' points to is not held"
                ));
            };
            match credential.at(reference)?.as_f64() {
                Some(number) => Ok(number),
                None => err(format!(
                    "the credential {said} holds no number at {reference}"
                )),
            }
        };
        let values = self
            .members
            .iter()
            .map(|member| match member {
                EdgeNode::Edge(edge) => one(&edge.name, &edge.said),
                EdgeNode::Compact { name, said } => one(name, said),
                EdgeNode::Group(group) => group.average_of(reference, far),
            })
            .collect::<Result<Vec<f64>>>()?;
        self.average(&values)
    }
}

/// One clause of the rule section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The labels from the rule section down to the clause, joined with `.`; empty for the
    /// section's own text.
    pub path: String,
    /// The digest of the clause's block, where it has one.
    pub said: Option<String>,
    /// The legal text; none where the clause is given by its digest alone.
    pub legal: Option<String>,
}

/// A section of a credential as a message of its own: `sch`, `att`, `agg`, `edg` or `rul`. It
/// holds `v`, `t`, `d` and the one section. The digest `d` is the message's own; the section
/// inside has the digest the credential's most compact form holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub sad: Sad,
    /// The message's bytes, in the kind its version string states.
    pub raw: Vec<u8>,
}

/// The labels with a set meaning at every level of a credential.
const RESERVED_LABELS: [&str; 9] = ["d", "u", "i", "rd", "dt", "n", "o", "w", "l"];
const GROUP_OPERATORS: [&str; 6] = ["AND", "OR", "NAND", "NOR", "AVG", "WAVG"];
const EDGE_OPERATORS: [&str; 4] = ["I2I", "NI2I", "DI2I", "NOT"];
/// The section messages: the type, and the section each carries.
const SECTIONS: [(&str, &str); 5] = [
    ("sch", "s"),
    ("att", "a"),
    ("agg", "A"),
    ("edg", "e"),
    ("rul", "r"),
];

/// Whether text is one whole digest primitive.
pub fn is_said(text: &str) -> bool {
    digest::code_of(text)
        .and_then(|code| cesr::full_size(code).ok())
        .is_some_and(|size| size == text.len())
        && cesr::decode(text).is_ok()
}

/// Holds a block to the order of its reserved fields: those present come first, in the order
/// of `reserved`.
fn reserved_order(block: &Sad, reserved: &[&str], what: &str) -> Result<()> {
    let mut at = 0;
    let mut past = false;
    for label in block.keys() {
        match reserved.iter().position(|r| r == label) {
            Some(found) if !past && found >= at => at = found + 1,
            Some(_) => {
                return err(format!(
                    "the reserved fields of {what} are {}, in that order and before its other fields, and this one has {}",
                    reserved.join(" "),
                    block.keys().map(String::as_str).collect::<Vec<_>>().join(" ")
                ))
            }
            None => past = true,
        }
    }
    Ok(())
}

fn weight_of(block: &Sad, what: &str) -> Result<Option<f64>> {
    match block.get("w") {
        None => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_f64()),
        Some(Value::String(s)) => s
            .parse()
            .map(Some)
            .or_else(|_| err(format!("the weight of {what} is not a number"))),
        Some(_) => err(format!("the weight of {what} is not a number")),
    }
}

fn own_said(block: &Sad) -> Option<String> {
    block.get("d").and_then(Value::as_str).map(str::to_string)
}

fn edge_of(name: &str, block: &Sad) -> Result<Edge> {
    let what = format!("the edge '{name}'");
    reserved_order(block, &["d", "u", "n", "s", "o", "w"], &what)?;
    let Some(Value::String(said)) = block.get("n") else {
        return err(format!(
            "{what} does not name a credential by digest in 'n'"
        ));
    };
    let schema = match block.get("s") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return err(format!("the schema of {what} is not a digest")),
    };
    let stated = match block.get("o") {
        None => vec![],
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(many)) => many
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => err(format!("an operator of {what} is not text")),
            })
            .collect::<Result<_>>()?,
        Some(_) => {
            return err(format!(
                "the operator of {what} is not text or a list of text"
            ))
        }
    };
    if let Some(other) = stated
        .iter()
        .find(|o| !EDGE_OPERATORS.contains(&o.as_str()))
    {
        return err(format!(
            "{what} states the operator '{other}'; an edge's operators are {}",
            EDGE_OPERATORS.join(", ")
        ));
    }
    Ok(Edge {
        name: name.to_string(),
        said: said.clone(),
        schema,
        operators: stated,
        weight: weight_of(block, &what)?,
        block: own_said(block),
        properties: block
            .iter()
            .filter(|(label, _)| !["d", "u", "n", "s", "o", "w"].contains(&label.as_str()))
            .map(|(label, value)| (label.clone(), value.clone()))
            .collect(),
    })
}

fn edge_group_of(name: &str, block: &Sad, top: bool) -> Result<EdgeGroup> {
    let what = if top {
        "the edge section".to_string()
    } else {
        format!("the edge group '{name}'")
    };
    reserved_order(block, &["d", "u", "o", "w"], &what)?;
    let operator = match block.get("o") {
        None => "AND".to_string(),
        Some(Value::String(o)) if GROUP_OPERATORS.contains(&o.as_str()) => o.clone(),
        Some(other) => {
            return err(format!(
                "{what} states the operator {other}; a group's operator is one of {}",
                GROUP_OPERATORS.join(", ")
            ))
        }
    };
    let weight = weight_of(block, &what)?;
    if top && weight.is_some() {
        return err("the edge section is in no group, so it has no weight 'w'");
    }
    let mut members = Vec::new();
    for (label, value) in block {
        if ["d", "u", "o", "w"].contains(&label.as_str()) {
            continue;
        }
        if RESERVED_LABELS.contains(&label.as_str()) {
            return err(format!(
                "{what} has a member under the reserved label '{label}'"
            ));
        }
        members.push(match value {
            Value::String(said) if is_said(said) => EdgeNode::Compact {
                name: label.clone(),
                said: said.clone(),
            },
            Value::Object(inner) if inner.contains_key("n") => {
                EdgeNode::Edge(edge_of(label, inner)?)
            }
            Value::Object(inner) => EdgeNode::Group(edge_group_of(label, inner, false)?),
            _ => {
                return err(format!(
                    "the member '{label}' of {what} is not an edge, a group or a digest"
                ))
            }
        });
    }
    Ok(EdgeGroup {
        name: name.to_string(),
        said: own_said(block),
        operator,
        weight,
        members,
    })
}

fn rules_of(path: &str, block: &Sad, out: &mut Vec<Rule>) -> Result<()> {
    let what = if path.is_empty() {
        "the rule section".to_string()
    } else {
        format!("the rule '{path}'")
    };
    reserved_order(block, &["d", "u", "l"], &what)?;
    let legal = match block.get("l") {
        None => None,
        Some(Value::String(l)) => Some(l.clone()),
        Some(_) => return err(format!("the legal text of {what} is not text")),
    };
    let nested: Vec<_> = block
        .iter()
        .filter(|(label, _)| !["d", "u", "l"].contains(&label.as_str()))
        .collect();
    if legal.is_some() || nested.is_empty() {
        if nested.is_empty() && legal.is_none() && !path.is_empty() {
            return err(format!(
                "{what} has no legal text 'l' and no rule inside it"
            ));
        }
        if legal.is_some() || !path.is_empty() {
            out.push(Rule {
                path: path.to_string(),
                said: own_said(block),
                legal,
            });
        }
    }
    for (label, value) in nested {
        if RESERVED_LABELS.contains(&label.as_str()) {
            return err(format!(
                "{what} has a rule under the reserved label '{label}'"
            ));
        }
        let below = if path.is_empty() {
            label.clone()
        } else {
            format!("{path}.{label}")
        };
        match value {
            Value::String(said) if is_said(said) => out.push(Rule {
                path: below,
                said: Some(said.clone()),
                legal: None,
            }),
            Value::String(text) => out.push(Rule {
                path: below,
                said: None,
                legal: Some(text.clone()),
            }),
            Value::Object(inner) => rules_of(&below, inner, out)?,
            _ => {
                return err(format!(
                    "the rule '{below}' is not a block, legal text or a digest"
                ))
            }
        }
    }
    Ok(())
}

/// Holds every block of a section to the place of its digest and nonce: `d` first where the
/// block has one, and `u` next, or first where it has no `d`.
fn blocks_in_order(value: &Value, what: &str) -> Result<()> {
    match value {
        Value::Array(items) => items.iter().try_for_each(|v| blocks_in_order(v, what)),
        Value::Object(map) => {
            let mut labels = map.keys().map(String::as_str);
            let first = labels.next();
            let second = labels.next();
            if map.contains_key("d") && first != Some("d") {
                return err(format!(
                    "a block of {what} holds its digest 'd' somewhere other than first"
                ));
            }
            let nonce_at = if map.contains_key("d") { second } else { first };
            if map.contains_key("u") && nonce_at != Some("u") {
                return err(format!(
                    "a block of {what} holds its nonce 'u' somewhere other than right after its digest"
                ));
            }
            map.values().try_for_each(|v| blocks_in_order(v, what))
        }
        _ => Ok(()),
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

/// The identifier of an aggregate section, where it may also be the root of a Merkle tree of the
/// blocks' digests ([`crate::merkle`]). Otherwise: the digest of the list of its blocks' digests, with
/// the identifier's own place at the head of the list filled with `#`. The list is serialized in
/// the kind of the credential that holds it.
pub fn aggregate_id(kind: Kind, saids: &[String], code: &str) -> Result<String> {
    let mut list = vec![Value::String("#".repeat(cesr::full_size(code)?))];
    list.extend(saids.iter().cloned().map(Value::String));
    digest::digest(code, &said::serialize_value(kind, &Value::Array(list))?)
}

/// An aggregate section in two forms: as given, with its identifier and the digest of each block
/// in full filled in, and most compact, which is the identifier alone. An entry of the list
/// after the first is a block or the digest of one. With `check`, the digests held must be the
/// ones computed.
fn aggregate_forms(kind: Kind, value: &Value, check: bool) -> Result<(Value, Value)> {
    let items = match value {
        Value::String(_) => return Ok((value.clone(), value.clone())),
        Value::Array(items) if items.is_empty() => return Ok((value.clone(), value.clone())),
        Value::Array(items) => items,
        _ => return err("an aggregate section is its identifier, or a list that starts with it"),
    };
    let Value::String(held) = &items[0] else {
        return err("the first entry of an aggregate section is its identifier");
    };
    let mut expanded = vec![Value::Null];
    let mut saids = Vec::new();
    for item in &items[1..] {
        match item {
            Value::String(said) if is_said(said) => {
                saids.push(said.clone());
                expanded.push(item.clone());
            }
            Value::Object(block) if block.contains_key("d") => {
                let (e, c) = compact(kind, item, "d", check)?;
                saids.push(c.as_str().unwrap_or("").to_string());
                expanded.push(e);
            }
            _ => {
                return err(
                    "an entry of an aggregate section is a block with its digest 'd', or the digest of one",
                )
            }
        }
    }
    let code = digest::code_of(held).unwrap_or(cesr::DIGEST);
    // An identifier that is the Merkle root of the blocks' digests stands as it is.
    let rooted = !held.is_empty() && merkle::root(code, &saids).is_ok_and(|root| root == *held);
    let id = match rooted {
        true => held.clone(),
        false => aggregate_id(kind, &saids, code)?,
    };
    if check && *held != id {
        return err(format!(
            "the aggregate section holds the identifier {held}, and its blocks give {id}"
        ));
    }
    expanded[0] = Value::String(id.clone());
    Ok((Value::Array(expanded), Value::String(id)))
}

/// A schema section in two forms: the schema with its `$id` filled in, and that digest. A
/// schema is one block: what is inside it is JSON Schema, where `d` is the name of a property
/// and not a digest.
fn schema_forms(kind: Kind, value: &Value, check: bool) -> Result<(Value, Value)> {
    let Value::Object(map) = value else {
        return Ok((value.clone(), value.clone()));
    };
    let held = map.get("$id").and_then(Value::as_str).unwrap_or("");
    let code = digest::code_of(held).unwrap_or(cesr::DIGEST);
    let said = block_said(kind, map, "$id", code)?;
    if check && held != said {
        return err(format!(
            "the schema holds the digest {held}, and its digest is {said}"
        ));
    }
    let mut filled = map.clone();
    filled.insert("$id".into(), Value::String(said.clone()));
    Ok((Value::Object(filled), Value::String(said)))
}

/// A version 2 credential and its most compact form, from fields whose digests are still to be
/// made (or, with `check`, to be held to).
fn version_2(fields: &Sad, kind: Kind, check: bool) -> Result<(Sad, Sad)> {
    let mut expanded = Sad::new();
    let mut compacted = Sad::new();
    for (k, v) in fields {
        let (e, c) = match k.as_str() {
            "s" => schema_forms(kind, v, check)?,
            "a" | "e" | "r" => compact(kind, v, "d", check)?,
            "A" => aggregate_forms(kind, v, check)?,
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

/// Holds the sections of a version 2 credential to their structure: the place of `d` and `u` in
/// every block, the reserved fields of edges, edge groups and rules, one of `a` and `A`, and the
/// form of a date.
/// Every `u` below a section is a nonce of 128 bits or more. Opaque data under `cargo` is not
/// looked into.
fn nonces(value: &Value) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (label, inner) in map {
                match (label.as_str(), inner) {
                    ("u", Value::String(u)) if !crate::salt::is_nonce(u) => {
                        return err(format!(
                            "a block's 'u' is '{u}', not a nonce of 128 bits or more"
                        ))
                    }
                    ("cargo", _) => {}
                    _ => nonces(inner)?,
                }
            }
            Ok(())
        }
        Value::Array(list) => list.iter().try_for_each(nonces),
        _ => Ok(()),
    }
}

fn structure(sad: &Sad) -> Result<()> {
    let empty = |v: Option<&Value>| match v {
        None => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        Some(Value::Array(l)) => l.is_empty(),
        Some(_) => false,
    };
    if !empty(sad.get("a")) && !empty(sad.get("A")) {
        return err("a credential has an attribute section or an aggregate section, not both");
    }
    for (label, what) in [
        ("a", "the attribute section"),
        ("A", "the aggregate section"),
        ("e", "the edge section"),
        ("r", "the rule section"),
    ] {
        if let Some(value) = sad.get(label) {
            blocks_in_order(value, what)?;
        }
    }
    // A section given in full is a block with its own digest, by which its most compact form
    // names it; one that is empty is absent.
    for (label, what) in [
        ("a", "the attribute section"),
        ("e", "the edge section"),
        ("r", "the rule section"),
    ] {
        if let Some(Value::Object(block)) = sad.get(label) {
            if !block.is_empty() && !block.contains_key("d") {
                return err(format!("{what} has no digest 'd' of its own"));
            }
        }
    }
    if let Some(Value::String(u)) = sad.get("u") {
        if !u.is_empty() && !crate::salt::is_nonce(u) {
            return err("the credential's 'u' is not a nonce of 128 bits or more");
        }
    }
    for label in ["a", "A", "e", "r"] {
        if let Some(value) = sad.get(label) {
            nonces(value)?;
        }
    }
    if let Some(section) = sad.get("a") {
        reserved_attributes(section, "the attribute section")?;
    }
    if let Some(Value::Array(blocks)) = sad.get("A") {
        for block in blocks {
            reserved_attributes(block, "a block of the aggregate section")?;
        }
    }
    if let Some(Value::Object(block)) = sad.get("e") {
        edge_group_of("", block, true)?;
    }
    if let Some(Value::Object(block)) = sad.get("r") {
        rules_of("", block, &mut Vec::new())?;
    }
    Ok(())
}

/// Holds the reserved labels among attributes to their meaning, at every level: `i` is an
/// identifier, `dt` a date and time, `rd` the digest of a registry, and `n`, `o`, `w` and `l`
/// belong to edges and rules, so no attribute has one of those names. (`d` and `u` are held to
/// their place and form with every other block.)
fn reserved_attributes(value: &Value, what: &str) -> Result<()> {
    let Value::Object(block) = value else {
        return Ok(());
    };
    for (label, held) in block {
        let text = held.as_str();
        match label.as_str() {
            "i" => {
                let whole = text.is_some_and(|i| {
                    matches!(cesr::Primitive::parse_text(i), Ok((_, used)) if used == i.len())
                });
                if !whole {
                    return err(format!("the 'i' in {what} is not an identifier"));
                }
            }
            "dt" => match text {
                Some(dt) => cesr::datetime(dt).map(|_| ())?,
                None => return err(format!("the 'dt' in {what} is not a date and time")),
            },
            "rd" => {
                if !text.is_some_and(|rd| rd.is_empty() || is_said(rd)) {
                    return err(format!("the 'rd' in {what} is not the digest of a registry"));
                }
            }
            "n" | "o" | "w" | "l" => {
                return err(format!(
                    "'{label}' is reserved for edges and rules, and {what} has an attribute of that name"
                ))
            }
            _ => reserved_attributes(held, what)?,
        }
    }
    Ok(())
}

/// The labels a caller does not write among the attributes it gives: each has a field of its
/// own in [`Terms`].
fn own_attributes(data: &Sad) -> Result<()> {
    for (label, field) in [("u", "nonce"), ("i", "recipient"), ("dt", "dt")] {
        if data.contains_key(label) {
            return err(format!(
                "the attribute '{label}' is reserved: it is given in the '{field}' of the terms"
            ));
        }
    }
    Ok(())
}

/// The form of a value in which the blocks at `paths` are in full and every other block that has
/// a digest is that digest. `path` is where the value sits: labels joined with `.`.
fn disclosed(kind: Kind, value: &Value, label: &str, path: &str, paths: &[&str]) -> Result<Value> {
    let below = |name: &str| {
        if path.is_empty() {
            name.to_string()
        } else {
            format!("{path}.{name}")
        }
    };
    match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(n, item)| disclosed(kind, item, "d", &below(&n.to_string()), paths))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        Value::Object(map) => {
            let (expanded, compacted) = compact(kind, value, label, true)?;
            if map.contains_key(label) && !paths.contains(&path) {
                return Ok(compacted);
            }
            let mut out = Sad::new();
            for (k, v) in map {
                out.insert(k.clone(), disclosed(kind, v, "d", &below(k), paths)?);
            }
            if let Some(said) = expanded.get(label) {
                out.insert(label.to_string(), said.clone());
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Puts each block in `blocks` (by its digest) in the place of that digest in `value`. A digest
/// under a reserved label is not a block's place. It counts the places filled in `filled`.
fn expanded(value: &Value, blocks: &[(String, Value)], filled: &mut [usize]) -> Value {
    match value {
        Value::String(held) => match blocks.iter().position(|(said, _)| said == held) {
            Some(found) => {
                filled[found] += 1;
                expanded_inside(&blocks[found].1, blocks, filled)
            }
            None => value.clone(),
        },
        other => expanded_inside(other, blocks, filled),
    }
}

fn expanded_inside(value: &Value, blocks: &[(String, Value)], filled: &mut [usize]) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                // The first entry of an aggregate list is its identifier, not a block.
                .map(|(n, item)| match item {
                    Value::String(_) if n == 0 => item.clone(),
                    _ => expanded(item, blocks, filled),
                })
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let reserved = RESERVED_LABELS.contains(&k.as_str()) || k == "s" || k == "$id";
                    let v = if reserved {
                        v.clone()
                    } else {
                        expanded(v, blocks, filled)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn as_bytes(kind: Kind, sad: &Sad) -> Result<Vec<u8>> {
    said::serialize_as(kind, sad)
}

/// The kind of the message at the head of `bytes`: CESR-native where it starts with a count
/// code, and otherwise the kind its version string states.
pub(crate) fn kind_at(bytes: &[u8]) -> Result<Kind> {
    if bytes.first() == Some(&b'-') {
        return Ok(Kind::Cesr);
    }
    // The version string follows the first label: one byte of map head in JSON, CBOR and
    // MessagePack, then the label `v` in two to four bytes.
    (2..=8)
        .find_map(|at| Version::at(bytes.get(at..)?))
        .map(|version| version.kind)
        .map_or_else(|| err("the bytes do not start with a version string"), Ok)
}

fn text_of(raw: &[u8]) -> Result<&str> {
    std::str::from_utf8(raw)
        .or_else(|_| err("the message is in CBOR or MessagePack, and has no text"))
}

pub fn credential(terms: &Terms) -> Result<Credential> {
    credential_as(terms, Format::V1)
}

/// A credential in the given protocol version and kind: JSON, or the CESR-native form for
/// version 2. A version 2 credential states its message type `acm`, names its registry by digest
/// in `rd`, holds `dt` in its attributes only where one is given, and has the digest of its most
/// compact form.
pub fn credential_as(terms: &Terms, format: Format) -> Result<Credential> {
    if format.version == 1 {
        if format.kind != Kind::Json {
            return err("a version 1 credential is written in JSON");
        }
        // keripy writes `i` where the caller's attributes put it, so version 1 takes it there.
        return version_1(terms);
    }
    own_attributes(&terms.data)?;
    let text = |s: &str| Value::String(s.to_string());
    let mut subject = Sad::new();
    subject.insert("d".into(), text(""));
    if let Some(nonce) = terms.attribute_nonce.as_ref().or(terms.nonce.as_ref()) {
        subject.insert("u".into(), text(nonce));
    }
    if let Some(recipient) = &terms.recipient {
        subject.insert("i".into(), text(recipient));
    }
    if !terms.dt.is_empty() {
        cesr::datetime(&terms.dt)?;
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
    match &terms.aggregate {
        None => sad.insert("a".into(), Value::Object(subject)),
        Some(blocks) => {
            let mut list = vec![text("")];
            for block in blocks {
                let Value::Object(given) = block else {
                    return err("each block of an aggregate section is a map");
                };
                let mut ordered = Sad::new();
                ordered.insert("d".into(), text(""));
                for (k, v) in given {
                    if k != "d" {
                        ordered.insert(k.clone(), v.clone());
                    }
                }
                list.push(Value::Object(ordered));
            }
            if terms.aggregate_tree {
                let saids = list[1..]
                    .iter()
                    .map(|block| {
                        let (_, said) = compact(format.kind, block, "d", false)?;
                        Ok(said.as_str().unwrap_or("").to_string())
                    })
                    .collect::<Result<Vec<_>>>()?;
                list[0] = text(&merkle::root(cesr::DIGEST, &saids)?);
            }
            sad.insert("A".into(), Value::Array(list))
        }
    };
    // A section given in full has its own digest first, as the attribute section does.
    let digested = |section: &Value| match section {
        Value::Object(given) if !given.is_empty() && !given.contains_key("d") => {
            let mut ordered = Sad::new();
            ordered.insert("d".into(), text(""));
            ordered.extend(given.clone());
            Value::Object(ordered)
        }
        other => other.clone(),
    };
    if let Some(edges) = &terms.edges {
        sad.insert("e".into(), digested(edges));
    }
    if let Some(rules) = &terms.rules {
        sad.insert("r".into(), digested(rules));
    }
    let (sad, _) = version_2(&sad, format.kind, false)?;
    structure(&sad)?;
    Ok(Credential {
        raw: as_bytes(format.kind, &sad)?,
        sad,
    })
}

fn version_1(terms: &Terms) -> Result<Credential> {
    let text = |s: &str| Value::String(s.to_string());
    let mut subject = Sad::new();
    subject.insert("d".into(), text(""));
    if let Some(nonce) = terms.attribute_nonce.as_ref().or(terms.nonce.as_ref()) {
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
        raw: said::serialize(&sad).into_bytes(),
        sad,
    })
}

/// Whether a field map lifted off a stream is a credential or a section message: it states the
/// ACDC protocol and has no message type, or one of `acm`, `act`, `acg`, `sch`, `att`, `agg`,
/// `edg` and `rul`. A registry event states the ACDC protocol too, and is an event.
pub fn is_credential_body(sad: &Sad) -> bool {
    let acdc = sad
        .get("v")
        .and_then(Value::as_str)
        .and_then(|v| Version::parse(v).ok())
        .is_some_and(|version| version.protocol == "ACDC");
    let ilk = sad.get("t").and_then(Value::as_str);
    acdc && ilk.is_none_or(|t| {
        matches!(t, "acm" | "act" | "acg") || SECTIONS.iter().any(|(section, _)| *section == t)
    })
}

/// Whether a message body is an event of a registry of the specification (`rip`, `upd` or
/// `bup`): [`crate::registry`] reads and verifies it.
pub fn is_registry_body(sad: &Sad) -> bool {
    let acdc = sad
        .get("v")
        .and_then(Value::as_str)
        .and_then(|v| Version::parse(v).ok())
        .is_some_and(|version| version.protocol == "ACDC");
    acdc && matches!(
        sad.get("t").and_then(Value::as_str),
        Some("rip" | "upd" | "bup")
    )
}

/// A credential as it travels in a stream: its bytes, then attachments of its own. The
/// attachments are those of any message that is not a key event: signatures by its issuer's
/// keys under an event of the issuer's log, signatures by keys that cannot rotate, or the place
/// in the issuer's log that seals the credential's digest.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    pub credential: Credential,
    /// The credential as a message body, with the attachments.
    pub message: Message,
}

impl Signed {
    /// A credential with no attachments yet. They are added to `message`.
    pub fn new(credential: Credential) -> Self {
        let body = Event {
            ked: credential.sad.clone(),
            raw: credential.raw.clone(),
        };
        Self {
            credential,
            message: Message::new(body, vec![]),
        }
    }

    /// The credential a message carries, read and verified. Nothing where the message is not
    /// a credential.
    pub fn of(message: Message) -> Result<Option<Self>> {
        let typed = message.event.ked.get("t").and_then(Value::as_str);
        let section = SECTIONS.iter().any(|(t, _)| Some(*t) == typed);
        if section || !is_credential_body(&message.event.ked) {
            return Ok(None);
        }
        let credential = Credential::from_bytes(&message.event.raw)?;
        Ok(Some(Self {
            credential,
            message,
        }))
    }

    /// The credential's bytes, then its attachments as text.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.message.encode_bytes()
    }

    /// Checks the attachments against the log: who signed the credential, or which event of
    /// its issuer's log seals it. A credential with no attachments is refused, as its issuer
    /// has neither signed nor sealed it here.
    pub fn authenticate(&self, log: &Log) -> Result<Checked> {
        routed::authenticate(&self.message, log)
    }
}

/// Every credential in a stream, each with the attachments that follow it. The credentials may
/// differ in serialization: each is found and read by its version string, or by its count
/// code where it is CESR-native. Key events and other messages in the stream are passed over;
/// [`Message::parse_bytes`] gives those.
pub fn read_stream(bytes: &[u8]) -> Result<Vec<Signed>> {
    let mut out = Vec::new();
    for message in Message::parse_bytes(bytes)? {
        if let Some(signed) = Signed::of(message)? {
            out.push(signed);
        }
    }
    Ok(out)
}

impl Credential {
    /// The part of the credential a reference points to. A reference is a JSON Pointer
    /// (`/a/name`) or a SAD path (`-a-name`), from the top of the credential. An edge of
    /// another credential refers into this one so. A part inside a block that this form of the
    /// credential holds only as a digest is not there to point to.
    pub fn at(&self, reference: &str) -> Result<&Value> {
        // The top of the credential is borrowed as a value through its sections.
        let (first, rest) = if let Some(pointer) = reference.strip_prefix('/') {
            let (label, rest) = pointer.split_once('/').unwrap_or((pointer, ""));
            let label = label.replace("~1", "/").replace("~0", "~");
            (label, (!rest.is_empty()).then(|| format!("/{rest}")))
        } else if let Some(path) = reference.strip_prefix('-') {
            let (label, rest) = path.split_once('-').unwrap_or((path, ""));
            (
                label.to_string(),
                (!rest.is_empty()).then(|| format!("-{rest}")),
            )
        } else {
            return err(format!(
                "'{reference}' is not a JSON Pointer, which starts with '/', or a SAD path, which starts with '-'"
            ));
        };
        let absent = || crate::Error(format!("the credential holds nothing at {reference}"));
        let section = match crate::decimal::<usize>(&first) {
            Some(place) if reference.starts_with('-') => self.sad.values().nth(place),
            _ => self.sad.get(&first),
        }
        .ok_or_else(absent)?;
        match rest {
            None => Ok(section),
            Some(rest) if rest.starts_with('/') => section.pointer(&rest).ok_or_else(absent),
            Some(rest) => crate::path::resolve(section, &rest).map_err(|_| absent()),
        }
    }

    /// The message type: `acm`, `act` or `acg`. A version 2 credential that states none is of
    /// type `acm`. A version 1 credential has no message type.
    pub fn message_type(&self) -> Option<&str> {
        let version = Version::parse(self.sad.get("v")?.as_str()?).ok()?;
        match self.sad.get("t").and_then(Value::as_str) {
            Some(stated) => Some(stated),
            None if version.major == 2 => Some("acm"),
            None => None,
        }
    }

    /// A credential from its text, in JSON or in the CESR-native form. Its digest, and the digest
    /// of each block that has one, must hold.
    pub fn parse(raw: &str) -> Result<Self> {
        Self::from_bytes(raw.as_bytes())
    }

    /// The credential's text, where it is written in JSON or in the CESR-native form.
    pub fn text(&self) -> Result<&str> {
        text_of(&self.raw)
    }

    /// A credential from its bytes: JSON, CBOR, MessagePack or the CESR-native form, as its
    /// version string states. Its digest, and the digest of each block that has one, must hold.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let kind = kind_at(raw)?;
        let sad = said::deserialize(kind, raw)?;
        let version = Version::parse(said::text(&sad, "v")?)?;
        if Format::of(&version)?.version == 2 {
            return Self::parse_version_2(sad, &version, kind, raw);
        }
        let (protocol, size) = said::parse_version(said::text(&sad, "v")?)?;
        if protocol != "ACDC" || size != raw.len() || said::serialize(&sad).as_bytes() != raw {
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
                    "the digest of the credential's '{label}' block is not the digest of the block, though the credential's own digest holds: whoever made the credential gave the block this digest"
                ));
            }
        }
        said::text(&sad, "i")?;
        said::text(&sad, "s")?;
        Ok(Self {
            sad,
            raw: raw.to_vec(),
        })
    }

    fn parse_version_2(sad: Sad, version: &Version, kind: Kind, raw: &[u8]) -> Result<Self> {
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
        structure(&sad)?;
        said::text(&sad, "i")?;
        if !matches!(sad.get("s"), Some(Value::String(_) | Value::Object(_))) {
            return err("the credential has no schema");
        }
        if version.size != raw.len() || as_bytes(kind, &sad)? != raw {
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
            raw: raw.to_vec(),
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
            raw: as_bytes(version.kind, &compacted)?,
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
            raw: as_bytes(version.kind, &sad)?,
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
    /// A version 2 credential may hold `rd` inside its attribute section, or inside a block of
    /// its aggregate section, in place of the top level.
    pub fn registry(&self) -> Option<&str> {
        fn held(v: Option<&Value>) -> Option<&str> {
            v.and_then(Value::as_str).filter(|held| !held.is_empty())
        }
        ["ri", "rd"]
            .iter()
            .find_map(|label| held(self.sad.get(*label)))
            .or_else(|| held(self.attributes()?.get("rd")))
            .or_else(|| {
                self.aggregate()?
                    .iter()
                    .find_map(|block| held(block.get("rd")))
            })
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

    /// The entries of the aggregate section after its identifier: each a block, or the digest of
    /// a block that is not disclosed. None where the section is absent or is its identifier alone.
    pub fn aggregate(&self) -> Option<&[Value]> {
        match self.sad.get("A") {
            Some(Value::Array(items)) if !items.is_empty() => Some(&items[1..]),
            _ => None,
        }
    }

    /// The identifier of the aggregate section.
    pub fn aggregate_id(&self) -> Option<&str> {
        match self.sad.get("A") {
            Some(Value::String(id)) if !id.is_empty() => Some(id),
            Some(Value::Array(items)) => items.first().and_then(Value::as_str),
            _ => None,
        }
    }

    /// The digest of each entry of the aggregate section, in order.
    fn aggregate_saids(&self) -> Result<Vec<String>> {
        let Some(entries) = self.aggregate() else {
            return err("the credential holds no list of an aggregate section");
        };
        Ok(entries
            .iter()
            .map(|entry| match entry {
                Value::String(said) => said.clone(),
                other => other["d"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// Whether the identifier of the aggregate section is the Merkle root of its entries'
    /// digests. The credential must hold the section's list.
    pub fn aggregate_is_tree(&self) -> bool {
        match (self.aggregate_id(), self.aggregate_saids()) {
            (Some(id), Ok(saids)) => digest::code_of(id)
                .and_then(|code| merkle::root(code, &saids).ok())
                .is_some_and(|root| root == id),
            _ => false,
        }
    }

    /// The proof that entry `j` of the aggregate section is under its identifier, for a section
    /// whose identifier is a Merkle root. The credential must hold the section's list.
    pub fn block_proof(&self, j: usize) -> Result<merkle::Proof> {
        if !self.aggregate_is_tree() {
            return err("the identifier of the aggregate section is not a Merkle root of its list");
        }
        let code = digest::code_of(self.aggregate_id().unwrap_or("")).unwrap_or(cesr::DIGEST);
        merkle::proof(code, &self.aggregate_saids()?, j)
    }

    /// Checks that a block handed over apart is one of the aggregate section's, for a section
    /// whose identifier is a Merkle root: the block's digest holds, and the proof shows that
    /// digest under the identifier. The credential may be in its most compact form.
    pub fn holds_block(&self, block: &Value, proof: &merkle::Proof) -> Result<()> {
        let Some(id) = self.aggregate_id() else {
            return err("the credential has no aggregate section");
        };
        if !block.is_object() || block.get("d").is_none() {
            return err("a block of an aggregate section is a map with its digest 'd'");
        }
        let (_, said) = compact(self.version()?.kind, block, "d", true)?;
        match proof.holds(id, said.as_str().unwrap_or("").as_bytes()) {
            true => Ok(()),
            false => {
                err("the proof does not show the block under the aggregate section's identifier")
            }
        }
    }

    /// The identifier the credential is issued to, where it names one: `i` at the top of the
    /// attribute section, or of a disclosed block of the aggregate section.
    pub fn recipient(&self) -> Option<&str> {
        match self.attributes() {
            Some(attributes) => attributes.get("i")?.as_str(),
            None => self
                .aggregate()?
                .iter()
                .find_map(|block| block.as_object()?.get("i")?.as_str()),
        }
    }

    fn version(&self) -> Result<Version> {
        let version = Version::parse(said::text(&self.sad, "v")?)?;
        if Format::of(&version)?.version != 2 {
            return err("only a version 2 credential is disclosed by degrees against one digest");
        }
        Ok(version)
    }

    fn rebuilt(&self, sad: Sad, kind: Kind) -> Result<Self> {
        let (sad, _) = version_2(&sad, kind, true)?;
        if sad.get("d") != self.sad.get("d") {
            return err("the form made does not have the digest of the credential");
        }
        Ok(Self {
            raw: as_bytes(kind, &sad)?,
            sad,
        })
    }

    /// The credential with the blocks at `paths` in full and every other block that has a digest
    /// given by that digest. A path is the labels down to a block joined with `.`: `a` for the
    /// attribute section, `e.reports` for a group inside the edge section, `A` for the list of
    /// the aggregate section and `A.2` for its second block. A block is in full only when every
    /// block above it is. The form has the digest of the credential.
    pub fn disclose(&self, paths: &[&str]) -> Result<Self> {
        let version = self.version()?;
        let mut sad = Sad::new();
        for (k, v) in &self.sad {
            let formed = match k.as_str() {
                "s" => {
                    let (full, said) = schema_forms(version.kind, v, true)?;
                    if paths.contains(&"s") {
                        full
                    } else {
                        said
                    }
                }
                "a" | "e" | "r" => disclosed(version.kind, v, "d", k, paths)?,
                "A" => {
                    let (_, id) = aggregate_forms(version.kind, v, true)?;
                    match v {
                        Value::Array(items) if paths.contains(&"A") && !items.is_empty() => {
                            let mut list = vec![id];
                            for (n, item) in items.iter().enumerate().skip(1) {
                                list.push(disclosed(
                                    version.kind,
                                    item,
                                    "d",
                                    &format!("A.{n}"),
                                    paths,
                                )?);
                            }
                            Value::Array(list)
                        }
                        _ => id,
                    }
                }
                _ => v.clone(),
            };
            sad.insert(k.clone(), formed);
        }
        self.rebuilt(sad, version.kind)
    }

    /// The credential with each block in `blocks` put in the place of its digest: a section, a
    /// block nested in one, a block of the aggregate section, or the aggregate list itself in
    /// the place of its identifier. Each block is held to its digest, and each must have a place.
    pub fn expand(&self, blocks: &[Value]) -> Result<Self> {
        let version = self.version()?;
        let mut keyed = Vec::new();
        for block in blocks {
            let (full, said) = match block {
                Value::Array(_) => aggregate_forms(version.kind, block, true)?,
                Value::Object(map) => {
                    if map.contains_key("$id") {
                        schema_forms(version.kind, block, true)?
                    } else if map.contains_key("d") {
                        compact(version.kind, block, "d", true)?
                    } else {
                        return err("a block handed over has no digest of its own");
                    }
                }
                _ => {
                    return err("a block handed over is a map, or the list of an aggregate section")
                }
            };
            keyed.push((said.as_str().unwrap_or("").to_string(), full));
        }
        let mut filled = vec![0usize; keyed.len()];
        let mut sad = Sad::new();
        for (k, v) in &self.sad {
            let formed = match k.as_str() {
                "s" | "a" | "A" | "e" | "r" => expanded(v, &keyed, &mut filled),
                _ => v.clone(),
            };
            sad.insert(k.clone(), formed);
        }
        if let Some(unplaced) = filled.iter().position(|n| *n == 0) {
            return err(format!(
                "the credential holds the digest {} nowhere, so the block with that digest is not part of it",
                keyed[unplaced].0
            ));
        }
        structure(&sad)?;
        self.rebuilt(sad, version.kind)
    }

    /// One section as a message of its own: `s`, `a`, `A`, `e` or `r`. The section must be held
    /// in full, since a message that held only its digest would say nothing.
    pub fn section(&self, label: &str) -> Result<Section> {
        let version = self.version()?;
        let Some((ilk, _)) = SECTIONS.iter().find(|(_, l)| *l == label) else {
            return err(format!("'{label}' is not a section: s, a, A, e or r"));
        };
        let value = match self.sad.get(label) {
            Some(value @ (Value::Object(_) | Value::Array(_))) => value.clone(),
            _ => {
                return err(format!(
                    "the credential does not hold its '{label}' section in full"
                ))
            }
        };
        let mut sad = Sad::new();
        sad.insert(
            "v".into(),
            Value::String(Format::v2(version.kind).version_string("ACDC")?),
        );
        sad.insert("t".into(), Value::String((*ilk).to_string()));
        sad.insert("d".into(), Value::String(String::new()));
        sad.insert(label.to_string(), value);
        let sad = said::saidify_in(version.kind, &sad, &["d"], cesr::DIGEST)?;
        Ok(Section {
            raw: as_bytes(version.kind, &sad)?,
            sad,
        })
    }

    /// Whether this is a metadata credential: one with an empty top-level `u`. It commits to
    /// the issuer, schema, edges and rules of a credential not yet disclosed, and its digest is
    /// not that credential's.
    pub fn is_metadata(&self) -> bool {
        self.sad.get("u").and_then(Value::as_str) == Some("")
    }

    /// Whether the credential is private: it holds a top-level nonce `u`.
    pub fn is_private(&self) -> bool {
        self.sad
            .get("u")
            .and_then(Value::as_str)
            .is_some_and(|u| !u.is_empty())
    }

    /// Whether the attribute section is private: it is in full and holds a nonce `u`. A section
    /// with none is public even when it is given by its digest.
    pub fn has_private_attributes(&self) -> bool {
        self.attributes()
            .and_then(|a| a.get("u"))
            .and_then(Value::as_str)
            .is_some_and(|u| !u.is_empty())
    }

    /// The metadata credential for this one: the same issuer, schema, edges and rules, an empty
    /// top-level `u`, and no attributes. In a message with fixed fields the attribute or
    /// aggregate section is empty; in a field map it is left out. With `registry` false, `rd` is
    /// emptied or left out too, for a holder who shows the registry only after the terms are
    /// agreed. Its digest is its own, so it is no point of correlation with this one.
    pub fn metadata(&self, registry: bool) -> Result<Self> {
        let version = self.version()?;
        let fixed = matches!(
            self.sad.get("t").and_then(Value::as_str),
            Some("act" | "acg")
        );
        let mut sad = Sad::new();
        for (k, v) in &self.sad {
            match k.as_str() {
                "d" => {
                    sad.insert(k.clone(), Value::String(String::new()));
                    sad.insert("u".into(), Value::String(String::new()));
                }
                "u" => {}
                "a" | "A" if fixed => {
                    sad.insert(k.clone(), Value::String(String::new()));
                }
                "a" | "A" => {}
                "rd" if !registry && fixed => {
                    sad.insert(k.clone(), Value::String(String::new()));
                }
                "rd" if !registry => {}
                _ => {
                    sad.insert(k.clone(), v.clone());
                }
            }
        }
        let (sad, _) = version_2(&sad, version.kind, false)?;
        Ok(Self {
            raw: as_bytes(version.kind, &sad)?,
            sad,
        })
    }

    /// The edge section as a tree, where the credential holds it in full. None where it has no
    /// edge section, or holds only the section's digest.
    pub fn edge_group(&self) -> Result<Option<EdgeGroup>> {
        match self.sad.get("e") {
            Some(Value::Object(block)) => edge_group_of("", block, true).map(Some),
            _ => Ok(None),
        }
    }

    /// The credentials this one points to: every edge of the edge section and of the groups in
    /// it. What the section holds that cannot be followed is in `unread_edges`.
    pub fn edges(&self) -> Vec<Edge> {
        match self.edge_group() {
            Ok(Some(group)) => group.edges(),
            _ => vec![],
        }
    }

    /// What stops the edges from being followed, each in words: the section given by its digest
    /// alone, or written other than as a map, or not well formed. A verifier reports these; it
    /// does not pass over them.
    pub fn unread_edges(&self) -> Vec<String> {
        match self.sad.get("e") {
            None => vec![],
            Some(Value::String(said)) if said.is_empty() => vec![],
            Some(Value::String(_)) => vec![
                "The edge section is given by its digest alone, so the credentials it names are not followed."
                    .to_string(),
            ],
            Some(Value::Object(block)) => match edge_group_of("", block, true) {
                Ok(_) => vec![],
                Err(e) => vec![format!(
                    "The edge section is not well formed, so the credentials it names are not followed: {e}."
                )],
            },
            Some(_) => vec![
                "The edges block is not written as a map of edges, which this crate does not read, so the credentials it names are not followed."
                    .to_string(),
            ],
        }
    }

    /// The clauses of the rule section, where the credential holds it in full.
    pub fn rules(&self) -> Result<Vec<Rule>> {
        let mut out = Vec::new();
        if let Some(Value::Object(block)) = self.sad.get("r") {
            rules_of("", block, &mut out)?;
        }
        Ok(out)
    }
}

impl Section {
    /// A section message from its text, in JSON or in the CESR-native form. Its own digest must
    /// hold, and so must the digest of the section inside it and of each block of that.
    pub fn parse(raw: &str) -> Result<Self> {
        Self::from_bytes(raw.as_bytes())
    }

    /// The message's text, where it is written in JSON or in the CESR-native form.
    pub fn text(&self) -> Result<&str> {
        text_of(&self.raw)
    }

    /// A section message from its bytes, in the kind its version string states.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let kind = kind_at(raw)?;
        let sad = said::deserialize(kind, raw)?;
        let version = Version::parse(said::text(&sad, "v")?)?;
        if version.protocol != "ACDC" || Format::of(&version)?.version != 2 || version.kind != kind
        {
            return err("a section message states the ACDC protocol, version 2, in the kind it is written in");
        }
        let ilk = said::text(&sad, "t")?;
        let Some((_, label)) = SECTIONS.iter().find(|(t, _)| *t == ilk) else {
            return err(format!(
                "'{ilk}' is not a section message: sch, att, agg, edg or rul"
            ));
        };
        if !sad.keys().map(String::as_str).eq(["v", "t", "d", label]) {
            return err(format!(
                "the fields of a '{ilk}' message are v t d {label}, all present and in that order"
            ));
        }
        if version.size != raw.len() || as_bytes(kind, &sad)? != raw {
            return err("the section message's bytes are not its serialization at the stated size");
        }
        if !said::verify_in(kind, &sad, &["d"]) {
            return err("the section message's digest is not the digest of the message");
        }
        let section = Self {
            sad,
            raw: raw.to_vec(),
        };
        section.section_said()?;
        Ok(section)
    }

    /// The label of the section the message carries: `s`, `a`, `A`, `e` or `r`.
    pub fn label(&self) -> &str {
        let ilk = self.sad.get("t").and_then(Value::as_str).unwrap_or("");
        SECTIONS
            .iter()
            .find(|(t, _)| *t == ilk)
            .map_or("", |(_, label)| label)
    }

    /// The section itself.
    pub fn value(&self) -> &Value {
        self.sad.get(self.label()).unwrap_or(&Value::Null)
    }

    /// The digest of the message.
    pub fn said(&self) -> &str {
        self.sad.get("d").and_then(Value::as_str).unwrap_or("")
    }

    /// The digest of the section: what the credential's most compact form holds in its place.
    /// It is empty for a section the message holds only as text.
    pub fn section_said(&self) -> Result<String> {
        let kind = said::kind_of(&self.sad)?;
        let (_, compacted) = match self.label() {
            "A" => aggregate_forms(kind, self.value(), true)?,
            "s" => schema_forms(kind, self.value(), true)?,
            _ => compact(kind, self.value(), "d", true)?,
        };
        Ok(compacted.as_str().unwrap_or("").to_string())
    }
}
