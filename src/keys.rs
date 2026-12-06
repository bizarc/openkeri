//! Ed25519 keys. A signer is made from a 32-byte seed the caller supplies, so
//! the crate needs no source of randomness and the same seed gives the same
//! key and the same signatures.

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

use crate::cesr::{self, IndexedSignature};
use crate::error::{err, Result};

pub struct Signer {
    key: SigningKey,
    transferable: bool,
}

impl Signer {
    pub fn from_seed(seed: &[u8; 32], transferable: bool) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
            transferable,
        }
    }

    /// A signer from a seed primitive (`A...`).
    pub fn from_qb64(seed: &str, transferable: bool) -> Result<Self> {
        let raw = cesr::decode_as(cesr::SEED, seed)?;
        Ok(Self::from_seed(
            &raw.try_into().expect("32 bytes"),
            transferable,
        ))
    }

    /// The public key as a primitive: `D...`, or `B...` for a non-transferable identifier.
    pub fn public_key(&self) -> String {
        let code = if self.transferable {
            cesr::KEY
        } else {
            cesr::KEY_NON_TRANSFERABLE
        };
        cesr::encode(code, self.key.verifying_key().as_bytes()).expect("32 bytes fit a key code")
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).to_bytes().to_vec()
    }

    /// A signature with its key's index, the same in this event's keys and in the prior next-key list.
    pub fn sign_indexed(&self, message: &[u8], index: u32) -> IndexedSignature {
        IndexedSignature::both(index, self.sign(message))
    }
}

/// The digest of a public key primitive, as the next-key list of an event commits to it.
pub fn key_digest(public_key: &str) -> String {
    cesr::digest(public_key.as_bytes())
}

/// Whether `signature` over `message` is by the key in the primitive `public_key` (`D...` or `B...`).
pub fn verify(public_key: &str, message: &[u8], signature: &[u8]) -> Result<bool> {
    let (code, raw) = cesr::decode(public_key)?;
    if code != cesr::KEY && code != cesr::KEY_NON_TRANSFERABLE {
        return err(format!("'{code}' is not an Ed25519 public key code"));
    }
    let Ok(key) = VerifyingKey::from_bytes(&raw.try_into().expect("32 bytes")) else {
        return err("the bytes are not an Ed25519 public key");
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return err("an Ed25519 signature is 64 bytes");
    };
    Ok(key.verify(message, &signature).is_ok())
}
