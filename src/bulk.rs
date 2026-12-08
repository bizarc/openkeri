//! Bulk issuance: one credential issued as a set of copies, each with its
//! own digest, so a holder can show a different copy in each setting and
//! the settings cannot be linked by digest. The issuer and the holder share
//! one salt and a template; every nonce in every copy is derived from the
//! salt (`salt`), so the copies themselves need not be sent.
//!
//! The issuer anchors one value for the whole set, the aggregate `B`:
//!
//! | value | how it is made |
//! |---|---|
//! | `d_k` | the digest of copy `k` |
//! | `v_k` | a blinding factor, the nonce derived at the path `k.` |
//! | `b_k` | the Blake3-256 digest of the text of `v_k` followed by the text of `d_k` |
//! | `B` | the Blake3-256 digest of the text of every `b_k` in order |
//!
//! `B` is anchored in the issuer's key event log as a digest seal, or it is
//! the `td` of an update in a registry. To show copy `k` a holder hands over
//! the copy, `v_k` and the list of every `b_k`; knowing the list tells
//! nobody the digest of any other copy.

use serde_json::Value;

use crate::acdc::{credential_as, Credential, Terms};
use crate::cesr;
use crate::error::{err, Result};
use crate::event::Format;
use crate::kel::Log;
use crate::merkle;
use crate::registry::{Registries, Standing, State};
use crate::said::Sad;
use crate::salt::{self, Tier};
use crate::seal::Seal;

/// A bulk-issued set.
#[derive(Debug, Clone)]
pub struct Set {
    pub credentials: Vec<Credential>,
    /// The blinding factor `v_k` of each copy.
    pub factors: Vec<String>,
    /// The blinded digest `b_k` of each copy.
    pub blinded: Vec<String>,
    /// The aggregate `B`.
    pub aggregate: String,
}

/// What a holder hands over with one copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The blinding factor `v_k` of the copy.
    pub factor: String,
    /// The blinded digest of every copy, in order.
    pub blinded: Vec<String>,
}

/// What a holder hands over with one copy of a set whose aggregate is a Merkle root: the copy's
/// blinding factor and the proof that its blinded digest is in the tree. The other copies'
/// blinded digests are not handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeProof {
    /// The blinding factor `v_k` of the copy.
    pub factor: String,
    /// The place of the copy's blinded digest in the tree of the set.
    pub inclusion: merkle::Proof,
}

/// How a bulk-issued copy is bound to the issuer's key state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    /// The issuer's log holds a digest seal of the aggregate, in the event at this number.
    Direct { anchored_at: u128 },
    /// A registry names the aggregate in `td`.
    Registry(Standing),
}

/// The blinded digest of a credential's digest: the digest of the factor's text followed by
/// the digest's text.
pub fn blinded(factor: &str, said: &str) -> String {
    cesr::digest(format!("{factor}{said}").as_bytes())
}

/// The aggregate `B` of a list of blinded digests.
pub fn aggregate(blinded: &[String]) -> String {
    cesr::digest(blinded.concat().as_bytes())
}

/// The blinding factor of copy `k`: the nonce at the path `k.`.
pub fn factor(salt: &[u8], k: usize, tier: Tier) -> Result<String> {
    salt::nonce(salt, &format!("{}.", salt::index(k as u128)), tier)
}

/// Gives each block inside `map` that has a nonce `u` its derived one: block `j` (counted from
/// zero among the blocks with a nonce at this level) at `path/j`, and so on down.
fn derive_nested(map: &mut Sad, path: &str, salt: &[u8], tier: Tier) -> Result<()> {
    let mut j = 0u128;
    for value in map.values_mut() {
        if let Value::Object(block) = value {
            if block.contains_key("u") {
                let below = format!("{path}/{}", salt::index(j));
                j += 1;
                block.insert("u".into(), Value::String(salt::nonce(salt, &below, tier)?));
                derive_nested(block, &below, salt, tier)?;
            }
        }
    }
    Ok(())
}

/// The terms of copy `k` of a template: the top-level nonce at the path `k`, the attribute
/// section's at `k/0` and those of blocks nested in it below that, or the nonce of aggregate
/// block `j` at `k/j`. Nonces in the edge and rule sections stay as the template has them.
pub fn copy(template: &Terms, k: usize, salt: &[u8], tier: Tier) -> Result<Terms> {
    let at = salt::index(k as u128);
    let mut terms = template.clone();
    terms.nonce = Some(salt::nonce(salt, &at, tier)?);
    match &mut terms.aggregate {
        None => {
            let section = format!("{at}/0");
            terms.attribute_nonce = Some(salt::nonce(salt, &section, tier)?);
            derive_nested(&mut terms.data, &section, salt, tier)?;
        }
        Some(blocks) => {
            for (j, block) in blocks.iter_mut().enumerate() {
                let Value::Object(block) = block else {
                    return err("each block of an aggregate section is a map");
                };
                let path = format!("{at}/{}", salt::index(j as u128));
                let mut ordered = Sad::new();
                ordered.insert("u".into(), Value::String(salt::nonce(salt, &path, tier)?));
                for (key, value) in block.iter() {
                    if key != "u" {
                        ordered.insert(key.clone(), value.clone());
                    }
                }
                *block = ordered;
            }
        }
    }
    Ok(terms)
}

/// A set of `copies` credentials from one template and one salt. `each` may change the terms
/// of a copy before it is made: its recipient, where each copy goes to another identifier of
/// the holder, or its registry, where each copy has its own.
pub fn issue_each(
    template: &Terms,
    copies: usize,
    salt: &[u8],
    tier: Tier,
    format: Format,
    each: &dyn Fn(usize, &mut Terms),
) -> Result<Set> {
    if copies == 0 {
        return err("a bulk-issued set holds at least one credential");
    }
    let mut set = Set {
        credentials: Vec::new(),
        factors: Vec::new(),
        blinded: Vec::new(),
        aggregate: String::new(),
    };
    for k in 0..copies {
        let mut terms = copy(template, k, salt, tier)?;
        each(k, &mut terms);
        let credential = credential_as(&terms, format)?;
        let v = factor(salt, k, tier)?;
        set.blinded.push(blinded(&v, credential.said()));
        set.factors.push(v);
        set.credentials.push(credential);
    }
    set.aggregate = aggregate(&set.blinded);
    Ok(set)
}

/// As [`issue_each`], with every copy made from the template as it stands.
pub fn issue(
    template: &Terms,
    copies: usize,
    salt: &[u8],
    tier: Tier,
    format: Format,
) -> Result<Set> {
    issue_each(template, copies, salt, tier, format, &|_, _| {})
}

impl Set {
    /// What a holder hands over with copy `k`.
    pub fn proof(&self, k: usize) -> Result<Proof> {
        match self.factors.get(k) {
            Some(factor) => Ok(Proof {
                factor: factor.clone(),
                blinded: self.blinded.clone(),
            }),
            None => err(format!("the set has no copy {k}")),
        }
    }

    /// The seal the issuer anchors for the set when it uses no registry.
    pub fn seal(&self) -> Result<Seal> {
        Seal::digest(&self.aggregate)
    }

    /// The aggregate `B` as the root of a Merkle tree ([`crate::merkle`]) of the blinded digests,
    /// in the place of the digest of their list.
    pub fn root(&self) -> Result<String> {
        merkle::root(cesr::DIGEST, &self.blinded)
    }

    /// The seal the issuer anchors for the root when it uses no registry: a typed seal that
    /// names the tree's construction.
    pub fn root_seal(&self) -> Result<Seal> {
        merkle::typed_seal(&self.root()?)
    }

    /// What a holder hands over with copy `k` of a set whose aggregate is the root.
    pub fn tree_proof(&self, k: usize) -> Result<TreeProof> {
        match self.factors.get(k) {
            Some(factor) => Ok(TreeProof {
                factor: factor.clone(),
                inclusion: merkle::proof(cesr::DIGEST, &self.blinded, k)?,
            }),
            None => err(format!("the set has no copy {k}")),
        }
    }
}

impl TreeProof {
    /// The root the proof gives for a credential with this digest.
    pub fn root_for(&self, said: &str) -> Result<String> {
        self.inclusion.root_of(&blinded(&self.factor, said))
    }
}

impl Proof {
    /// The aggregate the proof gives for a credential with this digest: the digest's blinded
    /// form must be in the list. None where it is not.
    pub fn aggregate_for(&self, said: &str) -> Option<String> {
        let mine = blinded(&self.factor, said);
        self.blinded
            .contains(&mine)
            .then(|| aggregate(&self.blinded))
    }
}

/// Checks that a credential is one of a bulk-issued set its issuer committed to. The credential
/// was parsed, so its digest holds; the digest's blinded form must be in the proof's list, and
/// the list's aggregate must be anchored: named in `td` by the registry `registry` (the one the
/// credential names, unless the holder gives it apart), or, with no registry, sealed in the
/// issuer's key event log.
pub fn verify(
    credential: &Credential,
    proof: &Proof,
    registry: Option<&str>,
    log: &Log,
    registries: &Registries,
) -> Result<Anchor> {
    let Some(aggregate) = proof.aggregate_for(credential.said()) else {
        return err("the credential's blinded digest is not in the list of the set");
    };
    anchor(credential, &aggregate, registry, log, registries, false)
}

/// As [`verify`], for a set whose aggregate is a Merkle root. The proof gives a root for the
/// credential's blinded digest, and that root must be anchored: named in `td` by the registry,
/// or, with no registry, sealed in the issuer's key event log in a typed seal of the tree's
/// construction, a Merkle tree root seal or a digest seal.
pub fn verify_in_tree(
    credential: &Credential,
    proof: &TreeProof,
    registry: Option<&str>,
    log: &Log,
    registries: &Registries,
) -> Result<Anchor> {
    let root = proof.root_for(credential.said())?;
    anchor(credential, &root, registry, log, registries, true)
}

fn anchor(
    credential: &Credential,
    aggregate: &str,
    registry: Option<&str>,
    log: &Log,
    registries: &Registries,
    tree: bool,
) -> Result<Anchor> {
    match registry.or(credential.registry()) {
        Some(rd) => {
            match registries.registry(rd, log) {
                None => return err(format!("the registry {rd} is not held")),
                Some(held) if held.issuer != credential.issuer() => {
                    return err("the registry belongs to another issuer")
                }
                Some(_) => {}
            }
            match registries.state(rd, aggregate, log) {
                State::Stated(standing) => Ok(Anchor::Registry(standing)),
                State::Hidden(_) => err(
                    "a blinded event of the registry is not disclosed, so the state of the set is not known",
                ),
                State::Unstated => err("the registry does not name the aggregate of the set"),
            }
        }
        None => {
            let Some(kel) = log.kel(credential.issuer()) else {
                return err(format!(
                    "the key event log of the issuer {} is not held",
                    credential.issuer()
                ));
            };
            let sealed = kel.find_seal(&Seal::digest(aggregate)?);
            let sealed = match tree {
                true => merkle::anchored(&kel, aggregate).or(sealed),
                false => sealed,
            };
            match sealed {
                Some(anchored_at) => Ok(Anchor::Direct { anchored_at }),
                None => err("the issuer's key event log holds no seal of the aggregate of the set"),
            }
        }
    }
}
