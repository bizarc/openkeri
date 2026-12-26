//! Encryption keys and ciphers. An X25519 key pair is derived from an
//! Ed25519 one, so an identifier's signing key also names where to encrypt
//! to it. A cipher is a sealed box: anyone can encrypt to a public key, and
//! only the private key opens it.
//!
//! | code | holds |
//! |---|---|
//! | `C` | an X25519 public key |
//! | `O` | an X25519 private key |
//! | `P` | the cipher of a seed primitive (44 characters) |
//! | `1AAH` | the cipher of a salt primitive (24 characters) |
//! | `4C`, `4D`, `4E` families | the cipher of a stream, of text-domain material, of binary-domain material |
//! | `4F` family | an HPKE base-mode cipher (feature `hpke`) |
//!
//! Sealing needs 32 bytes that are used once: the caller of this module
//! supplies them. (`keep` draws them from the operating system.) The
//! X448 key (`L`) is carried and not computed: no reference defines what
//! an X448 key is derived from.
//!
//! # HPKE
//!
//! CESR gives the `4F` family to "HPKE Base cipher bytes" and names no
//! suite. The Trust Spanning Protocol (Trust over IP, Release 1.0) does,
//! for the same codes, and this module computes that one for X25519 keys:
//! base mode (0x00) of RFC 9180 with DHKEM(X25519, HKDF-SHA256) (0x0020),
//! HKDF-SHA256 (0x0001) and ChaCha20Poly1305 (0x0003), sealed and opened
//! in one call. The bytes under the code are the encapsulated key (32
//! bytes) and then the ciphertext, whose last 16 bytes are the tag.
//!
//! The caller gives the two inputs HPKE binds a cipher to, `info` and
//! `aad`, and a cipher opens only under the same two. In a message of
//! that protocol `info` is the five bytes `YTSP-` and `aad` is the
//! version and the two identifiers as the envelope holds them; anywhere
//! else they are the caller's choice. The protocol's second suite, with
//! the key encapsulation MLKEM768-X25519 (0x647a), is not built: its keys
//! have no CESR code. Neither is any other mode or suite of RFC 9180.

use crypto_box::aead::rand_core::{CryptoRng, RngCore};
use crypto_box::{PublicKey, SecretKey};
use sha2::Digest as _;
use zeroize::Zeroizing;

use crate::cesr::{self, Primitive};
use crate::error::{err, Result};

pub const PUBLIC: &str = "C";
pub const PRIVATE: &str = "O";

/// The bytes the caller supplied, handed out once as the sealed box's ephemeral key. They are
/// wiped once the box is made.
struct Once(Zeroizing<[u8; 32]>);

impl RngCore for Once {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = self.0[i % 32];
        }
    }
    fn try_fill_bytes(
        &mut self,
        dest: &mut [u8],
    ) -> std::result::Result<(), crypto_box::aead::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Once {}

/// The X25519 public key that goes with an Ed25519 public key (`D...` or `B...`), as a `C` primitive.
pub fn public_from_signing_key(key: &str) -> Result<String> {
    let (code, raw) = cesr::decode(key)?;
    if !matches!(code, "D" | "B") {
        return err(format!("'{code}' is not an Ed25519 public key code"));
    }
    let point = curve25519_dalek::edwards::CompressedEdwardsY(raw.try_into().expect("32 bytes"))
        .decompress()
        .ok_or_else(|| crate::Error("the bytes are not an Ed25519 public key".into()))?;
    cesr::encode(PUBLIC, point.to_montgomery().as_bytes())
}

/// The X25519 private key that goes with an Ed25519 seed (`A...`), as an `O` primitive.
/// It is wiped when dropped, as are the bytes it is made from.
pub fn private_from_seed(seed: &str) -> Result<Zeroizing<String>> {
    let raw = Zeroizing::new(cesr::decode_as(cesr::SEED, seed)?);
    let mut hash = Zeroizing::new([0u8; 64]);
    sha2::Sha512::new_with_prefix(&*raw).finalize_into((&mut *hash).into());
    let scalar = &mut hash[..32];
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    cesr::encode(PRIVATE, scalar).map(Zeroizing::new)
}

fn seal(public: &str, plain: &[u8], once: &[u8; 32]) -> Result<Vec<u8>> {
    let key: [u8; 32] = cesr::decode_as(PUBLIC, public)?
        .try_into()
        .expect("32 bytes");
    PublicKey::from(key)
        .seal(&mut Once(Zeroizing::new(*once)), plain)
        .or_else(|_| err("the plaintext could not be sealed"))
}

/// The cipher of a seed (`A...`, `J...`, `Q...`) or a salt (`0A...`) primitive, to an X25519
/// public key: a `P` or a `1AAH` primitive. `once` is 32 bytes never used before.
pub fn encrypt_secret(public: &str, secret: &str, once: &[u8; 32]) -> Result<String> {
    drop(Zeroizing::new(cesr::decode(secret)?.1));
    let code = match secret.len() {
        44 => "P",
        24 => "1AAH",
        _ => return err("a seed is 44 characters and a salt is 24"),
    };
    cesr::encode(code, &seal(public, secret.as_bytes(), once)?)
}

/// The cipher of any bytes, as a variable-size primitive: family `C` for a stream, `D` for
/// text-domain material, `E` for binary-domain material.
pub fn encrypt(family: char, public: &str, plain: &[u8], once: &[u8; 32]) -> Result<String> {
    if !matches!(family, 'C'..='E') {
        return err(format!("'{family}' is not a family of sealed box ciphers"));
    }
    Primitive::variable(family, &seal(public, plain, once)?)?.text()
}

/// A private key while it opens a box. `crypto_box` wipes the scalar of its key when it is
/// dropped and not the bytes beside it, so those are written over first.
struct Opener(Box<SecretKey>);

impl Opener {
    fn new(key: &[u8; 32]) -> Self {
        Self(Box::new(SecretKey::from(*key)))
    }
}

impl Drop for Opener {
    fn drop(&mut self) {
        *self.0 = SecretKey::from([0u8; 32]);
        // The write is kept, though nothing reads the key again.
        std::hint::black_box(&*self.0);
    }
}

/// The plaintext of a cipher primitive, opened with an X25519 private key (`O...`).
/// The plaintext is wiped when dropped, since what a sealed box holds is most often a secret.
pub fn decrypt(cipher: &str, private: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (primitive, used) = Primitive::parse_text(cipher)?;
    let code = primitive.code.as_str();
    let sealed = matches!(code, "P" | "1AAH")
        || (cesr::sizes(code)?.full.is_none()
            && matches!(&code[code.len() - 1..], "C" | "D" | "E"));
    if !sealed || used != cipher.len() {
        return err(format!("'{code}' is not a sealed box cipher code"));
    }
    let raw = Zeroizing::new(cesr::decode_as(PRIVATE, private)?);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(raw[..].try_into().expect("32 bytes"));
    Opener::new(&key)
        .0
        .unseal(&primitive.raw)
        .map(Zeroizing::new)
        .or_else(|_| err("the cipher does not open with this key"))
}

/// The caller's 32 bytes as the generator HPKE draws the encapsulation's keying material from
/// (`ikmE` in RFC 9180). `drawn` counts what was asked for: sealing refuses unless it is 32.
#[cfg(feature = "hpke")]
struct OnceIkm<const N: usize = 32> {
    bytes: Zeroizing<[u8; N]>,
    drawn: usize,
}

#[cfg(feature = "hpke")]
impl<const N: usize> hpke::rand_core::TryRng for OnceIkm<N> {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Self::Error> {
        for slot in dest.iter_mut() {
            *slot = self.bytes[self.drawn % N];
            self.drawn += 1;
        }
        Ok(())
    }
}

#[cfg(feature = "hpke")]
impl<const N: usize> hpke::rand_core::TryCryptoRng for OnceIkm<N> {}

#[cfg(feature = "hpke")]
type HpkeKem = hpke::kem::X25519HkdfSha256;
#[cfg(feature = "hpke")]
type HpkeKdf = hpke::kdf::HkdfSha256;
#[cfg(feature = "hpke")]
type HpkeAead = hpke::aead::ChaCha20Poly1305;

/// The size of the encapsulated key of DHKEM(X25519, HKDF-SHA256), and of the tag of
/// ChaCha20Poly1305.
#[cfg(feature = "hpke")]
const HPKE_ENC: usize = 32;
#[cfg(feature = "hpke")]
const HPKE_TAG: usize = 16;

/// HPKE's `SealBase` to an X25519 public key (`C...`), in one call: the encapsulated key (32
/// bytes) and then the ciphertext with its tag, as the `4F` family of codes holds them. `info`
/// and `aad` are the caller's, and the cipher opens only under the same two. `once` is 32 bytes
/// never used before: the keying material of the encapsulation (`ikmE`).
#[cfg(feature = "hpke")]
pub fn seal_base(
    public: &str,
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    use hpke::{Deserializable as _, Serializable as _};
    let key = cesr::decode_as(PUBLIC, public)?;
    let key = <HpkeKem as hpke::Kem>::PublicKey::from_bytes(&key)
        .or_else(|_| err("the bytes are not an X25519 public key"))?;
    let mut ikm = OnceIkm {
        bytes: Zeroizing::new(*once),
        drawn: 0,
    };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HpkeKem>(
        &hpke::OpModeS::Base,
        &key,
        info,
        plain,
        aad,
        &mut ikm,
    )
    .or_else(|_| err("the plaintext could not be sealed to this key"))?;
    if ikm.drawn != 32 {
        return err("the encapsulation did not draw the 32 bytes once");
    }
    let mut sealed = enc.to_bytes().to_vec();
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

/// HPKE's `OpenBase` with an X25519 private key (`O...`): the plaintext of what [`seal_base`]
/// made, under the same `info` and `aad`. It is wiped when dropped.
#[cfg(feature = "hpke")]
pub fn open_base(
    private: &str,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    use hpke::Deserializable as _;
    if sealed.len() < HPKE_ENC + HPKE_TAG {
        return err("an HPKE cipher is at least an encapsulated key and a tag: 48 bytes");
    }
    let raw = Zeroizing::new(cesr::decode_as(PRIVATE, private)?);
    let key = <HpkeKem as hpke::Kem>::PrivateKey::from_bytes(&raw)
        .or_else(|_| err("the bytes are not an X25519 private key"))?;
    let (enc, ct) = sealed.split_at(HPKE_ENC);
    let enc = <HpkeKem as hpke::Kem>::EncappedKey::from_bytes(enc)
        .or_else(|_| err("the bytes are not an encapsulated key"))?;
    hpke::single_shot_open::<HpkeAead, HpkeKdf, HpkeKem>(
        &hpke::OpModeR::Base,
        &key,
        &enc,
        info,
        ct,
        aad,
    )
    .map(Zeroizing::new)
    .or_else(|_| err("the cipher does not open with this key, info and associated data"))
}

/// The hybrid KEM MLKEM768-X25519 (X-Wing; HPKE KEM id `0x647a`), with the check that the
/// X25519 part contributed to the shared secret.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
type HybridKem = hpke::kem::XWingRejectNonContrib;

/// The sizes of a hybrid KEM's public key and of its encapsulated key, in bytes. Its private
/// key is a seed of 32 bytes.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub const HYBRID_PUBLIC: usize = 1216;
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub const HYBRID_ENC: usize = 1120;

/// The public key of the hybrid KEM whose private key is this seed: 1,216 bytes. No CESR code
/// exists for either key, so both are bytes here.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub fn hybrid_public_from_seed(seed: &[u8; 32]) -> Result<Vec<u8>> {
    use hpke::{Deserializable as _, Kem as _, Serializable as _};
    let key = <HybridKem as hpke::Kem>::PrivateKey::from_bytes(seed)
        .or_else(|_| err("the bytes are not the seed of a hybrid KEM key"))?;
    Ok(HybridKem::sk_to_pk(&key).to_bytes().to_vec())
}

/// Whether the bytes are a public key of the hybrid KEM: 1,216 bytes whose ML-KEM part is in
/// range.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub fn is_hybrid_public(public: &[u8]) -> bool {
    use hpke::Deserializable as _;
    <HybridKem as hpke::Kem>::PublicKey::from_bytes(public).is_ok()
}

/// HPKE's `SealBase` to a public key of the hybrid KEM MLKEM768-X25519, with HKDF-SHA256 and
/// ChaCha20Poly1305 as in [`seal_base`]: the encapsulated key (1,120 bytes) and then the
/// ciphertext with its tag. `once` is 64 bytes never used before: the randomness of the
/// encapsulation, half for each part of the KEM.
///
/// Part of an experiment: built only with the feature `ml-kem` and `--cfg openkeri_unstable`,
/// and outside the version guarantees.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub fn seal_base_hybrid(
    public: &[u8],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
    once: &[u8; 64],
) -> Result<Vec<u8>> {
    use hpke::{Deserializable as _, Serializable as _};
    let key = <HybridKem as hpke::Kem>::PublicKey::from_bytes(public)
        .or_else(|_| err("the bytes are not a public key of the hybrid KEM: 1,216 bytes"))?;
    let mut randomness = OnceIkm::<64> {
        bytes: Zeroizing::new(*once),
        drawn: 0,
    };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HybridKem>(
        &hpke::OpModeS::Base,
        &key,
        info,
        plain,
        aad,
        &mut randomness,
    )
    .or_else(|_| err("the plaintext could not be sealed to this key"))?;
    if randomness.drawn != 64 {
        return err("the encapsulation did not draw the 64 bytes once");
    }
    let mut sealed = enc.to_bytes().to_vec();
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

/// HPKE's `OpenBase` with the seed of a hybrid KEM key: the plaintext of what
/// [`seal_base_hybrid`] made, under the same `info` and `aad`. It is wiped when dropped.
#[cfg(all(openkeri_unstable, feature = "ml-kem"))]
pub fn open_base_hybrid(
    seed: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    use hpke::Deserializable as _;
    if sealed.len() < HYBRID_ENC + HPKE_TAG {
        return err("a hybrid HPKE cipher is at least an encapsulated key and a tag: 1,136 bytes");
    }
    let key = <HybridKem as hpke::Kem>::PrivateKey::from_bytes(seed)
        .or_else(|_| err("the bytes are not the seed of a hybrid KEM key"))?;
    let (enc, ct) = sealed.split_at(HYBRID_ENC);
    let enc = <HybridKem as hpke::Kem>::EncappedKey::from_bytes(enc)
        .or_else(|_| err("the bytes are not an encapsulated key"))?;
    hpke::single_shot_open::<HpkeAead, HpkeKdf, HybridKem>(
        &hpke::OpModeR::Base,
        &key,
        &enc,
        info,
        ct,
        aad,
    )
    .map(Zeroizing::new)
    .or_else(|_| err("the cipher does not open with this key, info and associated data"))
}

/// An HPKE base-mode cipher as a primitive of the `F` family (`4F`, `5F`, `6F`, `7AAF`,
/// `8AAF`, `9AAF`, by size): [`seal_base`] under its code.
#[cfg(feature = "hpke")]
pub fn encrypt_hpke(
    public: &str,
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
    once: &[u8; 32],
) -> Result<String> {
    Primitive::variable('F', &seal_base(public, info, aad, plain, once)?)?.text()
}

/// The plaintext of a primitive of the `F` family, opened with an X25519 private key (`O...`)
/// under the `info` and `aad` it was sealed with. Any other code is refused, as is anything
/// after the primitive.
#[cfg(feature = "hpke")]
pub fn decrypt_hpke(
    cipher: &str,
    private: &str,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (primitive, used) = Primitive::parse_text(cipher)?;
    let code = primitive.code.as_str();
    if cesr::sizes(code)?.full.is_some() || !code.ends_with('F') || used != cipher.len() {
        return err(format!("'{code}' is not an HPKE base cipher code"));
    }
    open_base(private, info, aad, &primitive.raw)
}

/// The sealed box asks [`Once`] only to fill its 32-byte ephemeral key; the rest of the
/// generator's interface hands out the same bytes, in order, the same way.
#[cfg(test)]
mod tests {
    use super::*;

    fn once() -> Once {
        Once(Zeroizing::new(std::array::from_fn(|i| i as u8)))
    }

    #[test]
    fn the_bytes_are_handed_out_in_order_and_again_past_thirty_two() {
        assert_eq!(once().next_u32(), u32::from_le_bytes([0, 1, 2, 3]));
        assert_eq!(
            once().next_u64(),
            u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7])
        );
        let mut bytes = [0xffu8; 40];
        once().try_fill_bytes(&mut bytes).unwrap();
        let expected: Vec<u8> = (0..40).map(|i| (i % 32) as u8).collect();
        assert_eq!(bytes.to_vec(), expected);
    }
}
