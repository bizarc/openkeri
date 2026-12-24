//! Nonces derived from a shared salt. An issuer and a holder who share one
//! salt of about 128 bits derive the same nonce for each place a credential
//! needs one, so the nonces themselves are never sent: the blind of a
//! registry update, the `u` of each block of a bulk-issued credential, and
//! the factor that blinds a credential's digest in a bulk-issued set.
//!
//! The ACDC specification asks for a hierarchically deterministic derivation
//! and names the paths; it does not name the function. This module uses
//! keripy's: Argon2id (version 1.3) over the path as the password and the
//! salt as the salt, at one of keripy's cost tiers. The result is 32 bytes,
//! twice the salt, written as a `a` primitive (a 256-bit salty nonce).
//!
//! | path | what it derives |
//! |---|---|
//! | the sequence number of a registry event | the blind of a `bup` event |
//! | `k` | the top-level `u` of copy `k` of a bulk-issued credential |
//! | `k/0`, and `k/0/j` below it | the `u` of its attribute section, and of nested block `j` |
//! | `k/j` | the `u` of aggregate element `j` of copy `k` |
//! | `k.` | the factor that blinds the digest of copy `k` in the aggregate |
//!
//! Every number in a path is lowercase hex with no leading zeros.

use crate::cesr;
use crate::error::{err, Result};
use zeroize::Zeroizing;

/// The code of a 256-bit salty nonce.
pub const NONCE: &str = "a";
/// The code of a 128-bit salt.
pub const SALT: &str = "0A";

/// How much work one derivation costs. The first three are keripy's tiers; `Test` is the setting
/// keripy uses for test vectors, and is too cheap for a real salt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Low,
    Medium,
    High,
    Test,
}

impl Tier {
    /// Passes, and memory in kibibytes.
    #[cfg(feature = "argon2")]
    fn cost(self) -> (u32, u32) {
        match self {
            Tier::Low => (2, 65_536),
            Tier::Medium => (3, 262_144),
            Tier::High => (4, 1_048_576),
            Tier::Test => (1, 8),
        }
    }
}

/// A number as it is written in a derivation path: lowercase hex with no leading zeros.
pub fn index(n: u128) -> String {
    format!("{n:x}")
}

/// The sixteen bytes of a salt given as a `0A` primitive. They are wiped when dropped.
pub fn raw(salt: &str) -> Result<Zeroizing<Vec<u8>>> {
    cesr::decode_as(SALT, salt).map(Zeroizing::new)
}

/// `size` bytes stretched from the salt at the path.
#[cfg(feature = "argon2")]
pub fn stretch(salt: &[u8], path: &str, tier: Tier, size: usize) -> Result<Zeroizing<Vec<u8>>> {
    use argon2::{Algorithm, Argon2, Block, Params, Version};
    if salt.len() != 16 {
        return err("a salt is sixteen bytes");
    }
    let (passes, memory) = tier.cost();
    let params = Params::new(memory, passes, 1, Some(size))
        .map_err(|e| crate::Error(format!("the derivation cannot run: {e}")))?;
    let mut out = Zeroizing::new(vec![0u8; size]);
    // The memory Argon2id fills is made from the salt, and its last block gives the output.
    let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(path.as_bytes(), salt, &mut out, &mut blocks[..])
        .map_err(|e| crate::Error(format!("the derivation failed: {e}")))?;
    Ok(out)
}

#[cfg(not(feature = "argon2"))]
pub fn stretch(_salt: &[u8], _path: &str, _tier: Tier, _size: usize) -> Result<Zeroizing<Vec<u8>>> {
    err("this build leaves out Argon2, so it derives nothing from a salt (feature 'argon2')")
}

/// The nonce at a path: 32 bytes stretched from the salt, as a `a` primitive.
pub fn nonce(salt: &[u8], path: &str, tier: Tier) -> Result<String> {
    cesr::encode(NONCE, &stretch(salt, path, tier, 32)?)
}

/// Whether text is a nonce with about 128 bits of entropy or more: a `0A` or `a` primitive.
pub fn is_nonce(text: &str) -> bool {
    [SALT, NONCE]
        .iter()
        .any(|code| cesr::decode_as(code, text).is_ok())
}

/// The stand-in a build without Argon2 has in its place: it refuses, and says which feature it
/// leaves out. CI runs this with no default features.
#[cfg(all(test, not(feature = "argon2")))]
mod without_argon2 {
    use super::*;

    #[test]
    fn a_build_without_argon2_derives_nothing() {
        let refused = stretch(&[7; 16], "0", Tier::Test, 32)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("feature 'argon2'"), "{refused}");
        assert!(nonce(&[7; 16], "0", Tier::Test).is_err());
    }
}
