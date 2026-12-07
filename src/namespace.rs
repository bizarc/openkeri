//! Autonomic namespaces. An identifier may be the prefix of a longer,
//! namespaced identifier: the identifier itself, then whatever the namespace
//! adds, such as a path to a resource. Cryptographic operations apply to the
//! prefix alone, so a reader takes it out first.
//!
//! The specification fixes no syntax for what follows the prefix. An
//! identifier is one primitive of a known length, so the prefix is found by
//! its code and everything after it is the rest.

use crate::cesr::Primitive;
use crate::digest;
use crate::error::{err, Result};
use crate::keys::Algorithm;

/// A namespaced identifier split in two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespaced<'a> {
    /// The identifier: a public key or a digest, as a primitive.
    pub prefix: &'a str,
    /// What the namespace adds after it. Empty for a bare identifier.
    pub rest: &'a str,
}

/// Takes the identifier off the front of a namespaced identifier. The front must be a primitive
/// that can name an identifier: a public key or a digest.
pub fn split(namespaced: &str) -> Result<Namespaced<'_>> {
    let (_, used) = Primitive::parse_text(namespaced)?;
    let (prefix, rest) = namespaced.split_at(used);
    if Algorithm::of_key(prefix).is_err() && digest::code_of(prefix).is_none() {
        return err(format!(
            "{prefix} is neither a public key nor a digest, so it names no identifier"
        ));
    }
    Ok(Namespaced { prefix, rest })
}

/// Whether `namespaced` belongs to the namespace of the identifier `pre`.
pub fn within(namespaced: &str, pre: &str) -> bool {
    split(namespaced).is_ok_and(|n| n.prefix == pre)
}
