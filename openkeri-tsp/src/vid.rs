//! A verifiable identifier as the protocol reads one: a string in DID or URN syntax, and the
//! keys the identifier's own method binds to it.

use std::fmt;

use openkeri::cesr;
use openkeri::cipher;
use openkeri::keys::Algorithm;
use openkeri::threshold::Threshold;

use crate::{err, Result};

/// An identifier in one of the two syntaxes the text allows: a DID (W3C DID Core, section 3.1)
/// or a URN (RFC 8141). Two identifiers are the same only when their strings are the same.
///
/// A DID URL, with a path, a query or a fragment, is refused, and so is a URN with any of the
/// components RFC 8141 keeps out of the name (`?+`, `?=`, `#`): the text asks for an identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vid(String);

fn hex_pairs(text: &[u8], allowed: impl Fn(u8) -> bool) -> bool {
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'%' => {
                let pair = text.get(at + 1..at + 3);
                if !pair.is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit)) {
                    return false;
                }
                at += 3;
            }
            c if allowed(c) => at += 1,
            _ => return false,
        }
    }
    true
}

fn is_did(text: &str) -> bool {
    let Some((method, id)) = text
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let method_ok = !method.is_empty()
        && method
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let id_char = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':');
    method_ok && !id.is_empty() && !id.ends_with(':') && hex_pairs(id.as_bytes(), id_char)
}

fn is_urn(text: &str) -> bool {
    let mut parts = text.splitn(3, ':');
    let (Some(scheme), Some(nid), Some(nss)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let edge = |c: Option<u8>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let nid_ok = (2..=32).contains(&nid.len())
        && edge(nid.bytes().next())
        && edge(nid.bytes().last())
        && nid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let p_char = |c: u8| c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&c);
    scheme.eq_ignore_ascii_case("urn")
        && nid_ok
        && !nss.is_empty()
        && !nss.starts_with('/')
        && hex_pairs(nss.as_bytes(), p_char)
}

impl Vid {
    pub fn new(text: &str) -> Result<Self> {
        if is_did(text) || is_urn(text) {
            Ok(Self(text.into()))
        } else {
            err("an identifier is a DID or a URN, and this is neither")
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Vid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Vid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vid({})", self.0)
    }
}

/// What a party knows of an identifier: the keys its method binds to it now.
///
/// [`crate::keri::keys`] and [`crate::peer::resolve`] make one from what the identifier's method
/// verifies. A caller who fills the fields in another way answers for that binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub vid: Vid,
    /// The public signing keys, as CESR primitives, in the order the identifier's method gives
    /// them. A signature names its key by its place in this list.
    pub signing: Vec<String>,
    /// How many of those keys, or which weights of them, sign a message.
    pub threshold: Threshold,
    /// The X25519 public key (`C...`) a message to this identifier is sealed to, where it has one.
    pub encryption: Option<String>,
}

impl Keys {
    /// Refuses keys this stage cannot use: a signing key that is not Ed25519, a threshold that
    /// does not fit the keys, an encryption key that is not X25519.
    pub(crate) fn check(&self) -> Result<()> {
        if self.signing.is_empty() {
            return err(format!("{} has no signing key", self.vid));
        }
        for key in &self.signing {
            if Algorithm::of_key(key)?.0 != Algorithm::Ed25519 {
                return err(format!(
                    "{} signs with a key that is not Ed25519, and this stage reads only Ed25519 signatures",
                    self.vid
                ));
            }
            cesr::decode(key)?;
        }
        if !self.threshold.fits(self.signing.len()) {
            return err(format!(
                "the threshold of {} does not fit its {} signing keys",
                self.vid,
                self.signing.len()
            ));
        }
        if let Some(key) = &self.encryption {
            cesr::decode_as(cipher::PUBLIC, key)?;
        }
        Ok(())
    }
}
