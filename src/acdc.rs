//! Credentials (ACDC). A credential names its issuer, its schema, and the
//! registry that records whether it is issued or revoked. Its attributes are
//! a block with a digest of their own, and so are its edges, which name other
//! credentials by digest: a chain of credentials is a graph of digests.
//!
//! A credential carries no signature. Its issuer vouches for it by anchoring
//! the registry's issuance event in the issuer's key event log (`tel`), and
//! that log's events are what is signed.

use serde_json::Value;

use crate::error::{err, Result};
use crate::said::{self, Sad};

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

pub fn credential(terms: &Terms) -> Result<Credential> {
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
    /// A credential from its bytes. Its digest, and the digest of each block that has one, must hold.
    pub fn parse(raw: &str) -> Result<Self> {
        let sad: Sad = serde_json::from_str(raw)
            .or_else(|e| err(format!("the credential is not a JSON map: {e}")))?;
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

    pub fn said(&self) -> &str {
        self.sad.get("d").and_then(Value::as_str).unwrap_or("")
    }

    pub fn issuer(&self) -> &str {
        self.sad.get("i").and_then(Value::as_str).unwrap_or("")
    }

    pub fn registry(&self) -> Option<&str> {
        self.sad.get("ri").and_then(Value::as_str)
    }

    pub fn schema(&self) -> &str {
        self.sad.get("s").and_then(Value::as_str).unwrap_or("")
    }

    pub fn attributes(&self) -> Option<&Sad> {
        self.sad.get("a").and_then(Value::as_object)
    }

    /// The credentials this one points to. An edge is an entry of the `e` block that carries a digest in `n`.
    pub fn edges(&self) -> Vec<Edge> {
        let Some(Value::Object(block)) = self.sad.get("e") else {
            return vec![];
        };
        block
            .iter()
            .filter_map(|(name, v)| {
                let said = v.get("n")?.as_str()?.to_string();
                let schema = v.get("s").and_then(Value::as_str).map(str::to_string);
                Some(Edge {
                    name: name.clone(),
                    said,
                    schema,
                })
            })
            .collect()
    }
}
