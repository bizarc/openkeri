//! The post-quantum suite of the protocol: ML-DSA-65 signatures and HPKE with the hybrid KEM
//! MLKEM768-X25519 (the text, sections 3.3 and 3.4, and its section on the ML-DSA-65
//! signature).
//!
//! An experiment: this module exists only in a build with the feature `pq` and
//! `--cfg openkeri_unstable`, and it is outside the version guarantees. The text itself marks
//! the signature's code as provisional, and the KEM's HPKE entry is an Internet-Draft.
//!
//! # What the text gives
//!
//! An identifier signs with ML-DSA-65 or with Ed25519, by the type of its signing key. The
//! signature is pure ML-DSA-65 with an empty context, 3,309 bytes under the code `1AAQ`,
//! which has no index, inside the same `-K` group. A message is sealed with the hybrid KEM
//! when the receiver's encryption key is of that type: the suite, the `4F` codes, the frame
//! and what the cipher is bound to stay as they are. The sealed box has no hybrid form.
//!
//! # This crate's own
//!
//! * A signing key is the primitive keripy's development branch has for ML-DSA-65 (`2AAE`,
//!   or `2AAD`), as in openkeri. The text names no code for the key.
//! * No CESR code exists for a key of the hybrid KEM. Here an encryption key is CESR's
//!   primitive for bytes (the `4B` family) around the 1,216 bytes of the public key, and the
//!   private key is the same primitive around the 32 bytes of its seed. [`encryption_key`]
//!   and [`private_key`] write them. Neither form is ever in a message.
//! * A signature without an index cannot name its key, so an identifier that signs with
//!   ML-DSA-65 has exactly one signing key, and its signature stands alone in the group.
//! * Only `did:peer:4` has these keys here, with the two key prefixes of `tsp_sdk`, which
//!   are in the private-use range of the multicodec table. A KERI identifier with an
//!   ML-DSA-65 key is refused: its log publishes no key of the hybrid KEM.
//! * The encapsulation takes 64 bytes of randomness, and the interface of this crate gives
//!   32 that were never used before. The 64 are the SHA2-512 digest of a label and the 32.
//!   The receiver cannot tell how they were made.
//! * Opening refuses an encapsulation whose X25519 part contributes nothing to the shared
//!   secret, which the KEM's draft leaves to the implementation.

use openkeri::cesr::Primitive;
use openkeri::{cesr, cipher, digest};
use zeroize::Zeroizing;

use crate::message::{bytes_field, field};
use crate::{err, Result};

/// The code of an ML-DSA-65 signature in a message, and the characters of the whole primitive.
pub(crate) const SIGNATURE: &str = "1AAQ";
pub(crate) const SIGNATURE_CHARS: usize = 4416;

/// The multicodec prefixes `tsp_sdk` writes before an ML-DSA-65 key (0x300001) and before a
/// key of the hybrid KEM (0x300000) in a `did:peer:4`: both in the private-use range.
pub(crate) const MULTICODEC_SIGNING: [u8; 4] = [0x81, 0x80, 0xc0, 0x01];
pub(crate) const MULTICODEC_ENCRYPTION: [u8; 4] = [0x80, 0x80, 0xc0, 0x01];
/// The bytes of an ML-DSA-65 public key.
pub(crate) const SIGNING_KEY: usize = 1952;

/// What the 64 bytes of an encapsulation are made from, before the caller's 32.
const ONCE: &[u8] = b"openkeri-tsp MLKEM768-X25519 encapsulation";

/// The encryption key of an identifier from the 1,216 bytes of a public key of the hybrid
/// KEM: what [`crate::Keys::encryption`] holds for such an identifier.
pub fn encryption_key(public: &[u8]) -> Result<String> {
    if !cipher::is_hybrid_public(public) {
        return err("the bytes are not a public key of the hybrid KEM: 1,216 bytes");
    }
    Ok(field('B', public)?.to_string())
}

/// The private key of an identifier from the 32 bytes of a seed of the hybrid KEM: what
/// [`crate::Receiver::private`] holds for such an identifier. It is wiped when dropped.
pub fn private_key(seed: &[u8; 32]) -> Result<Zeroizing<String>> {
    field('B', seed)
}

/// The encryption key that goes with a private key made by [`private_key`].
pub fn encryption_key_of(private: &str) -> Result<String> {
    encryption_key(&cipher::hybrid_public_from_seed(&*seed(private)?)?)
}

/// The bytes of an encryption key of the hybrid KEM, or nothing where the key is of
/// another kind.
pub(crate) fn public(key: &str) -> Option<Vec<u8>> {
    let (bytes, used) = bytes_field('B', key, "the key").ok()?;
    (used == key.len() && cipher::is_hybrid_public(&bytes)).then_some(bytes)
}

fn seed(private: &str) -> Result<Zeroizing<[u8; 32]>> {
    let wrong = "the private key is not the seed of a hybrid KEM key: 32 bytes as bytes";
    let Ok((bytes, used)) = bytes_field('B', private, "the private key") else {
        return err(wrong);
    };
    let bytes = Zeroizing::new(bytes);
    match <[u8; 32]>::try_from(&bytes[..]) {
        Ok(seed) if used == private.len() => Ok(Zeroizing::new(seed)),
        _ => err(wrong),
    }
}

/// An HPKE cipher primitive to a key of the hybrid KEM: the encapsulated key and the
/// ciphertext under a `4F` code, as [`openkeri::cipher::encrypt_hpke`] writes one for X25519.
pub(crate) fn seal(
    public: &[u8],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
    once: &[u8; 32],
) -> Result<String> {
    let drawn = Zeroizing::new([ONCE, &once[..]].concat());
    let wide = Zeroizing::new(cesr::decode_as("0G", &digest::digest("0G", &drawn)?)?);
    let wide: Zeroizing<[u8; 64]> = Zeroizing::new(wide[..].try_into().expect("64 bytes"));
    let sealed = cipher::seal_base_hybrid(public, info, aad, plain, &wide)?;
    Ok(field('F', &sealed)?.to_string())
}

/// The plaintext of a cipher primitive made by [`seal`], opened with the receiver's private key.
pub(crate) fn open(
    sealed: &str,
    private: &str,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (primitive, used) = Primitive::parse_text(sealed)?;
    if used != sealed.len() || !primitive.code.ends_with('F') {
        return err("the cipher is not one HPKE cipher primitive");
    }
    cipher::open_base_hybrid(&*seed(private)?, info, aad, &primitive.raw)
}
