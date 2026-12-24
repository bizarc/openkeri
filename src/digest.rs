//! Digests behind the digest codes. The code of a digest primitive names its
//! algorithm, so a commitment or a SAID is checked with the algorithm it
//! was made with.
//!
//! | code | algorithm | feature |
//! |---|---|---|
//! | `E` | Blake3-256 | always |
//! | `F`, `G` | Blake2b-256, Blake2s-256 | `blake2` |
//! | `H`, `I` | SHA3-256, SHA2-256 | `sha3`, `sha2` |
//! | `0D` | Blake3-512 | always |
//! | `0E` | Blake2b-512 | `blake2` |
//! | `0F`, `0G` | SHA3-512, SHA2-512 | `sha3`, `sha2` |

use crate::cesr;
use crate::error::{err, Result};

/// The digest codes of the table.
pub const CODES: [&str; 9] = ["E", "F", "G", "H", "I", "0D", "0E", "0F", "0G"];

/// The digest code at the head of a primitive, where it has one.
pub fn code_of(primitive: &str) -> Option<&'static str> {
    let size = if primitive.starts_with('0') { 2 } else { 1 };
    let head = primitive.get(..size)?;
    CODES.into_iter().find(|code| *code == head)
}

/// The raw digest of `bytes` with the algorithm `code` names.
pub(crate) fn raw(code: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    #[cfg(any(feature = "blake2", feature = "sha3"))]
    fn of<D: digest::Digest>(bytes: &[u8]) -> Vec<u8> {
        D::digest(bytes).to_vec()
    }
    Ok(match code {
        "E" => blake3::hash(bytes).as_bytes().to_vec(),
        "0D" => {
            let mut out = vec![0u8; 64];
            blake3::Hasher::new()
                .update(bytes)
                .finalize_xof()
                .fill(&mut out);
            out
        }
        #[cfg(feature = "blake2")]
        "F" => of::<blake2::Blake2b<digest::consts::U32>>(bytes),
        #[cfg(feature = "blake2")]
        "G" => of::<blake2::Blake2s256>(bytes),
        #[cfg(feature = "blake2")]
        "0E" => of::<blake2::Blake2b512>(bytes),
        #[cfg(feature = "sha3")]
        "H" => of::<sha3::Sha3_256>(bytes),
        #[cfg(feature = "sha3")]
        "0F" => of::<sha3::Sha3_512>(bytes),
        #[cfg(feature = "sha2")]
        "I" => <sha2::Sha256 as sha2::Digest>::digest(bytes).to_vec(),
        #[cfg(feature = "sha2")]
        "0G" => <sha2::Sha512 as sha2::Digest>::digest(bytes).to_vec(),
        _ if CODES.contains(&code) => {
            return err(format!(
                "the digest behind the code '{code}' is not in this build"
            ))
        }
        _ => return err(format!("'{code}' is not a digest code")),
    })
}

/// The digest of `bytes` with the algorithm `code` names, as a primitive.
pub fn digest(code: &str, bytes: &[u8]) -> Result<String> {
    cesr::encode(code, &raw(code, bytes)?)
}

/// Whether `primitive` is the digest of `bytes`, by the algorithm its own code names.
pub fn holds(primitive: &str, bytes: &[u8]) -> Result<bool> {
    let Some(code) = code_of(primitive) else {
        return err(format!("'{primitive}' does not start with a digest code"));
    };
    Ok(digest(code, bytes)? == primitive)
}
