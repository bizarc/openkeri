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
//!
//! Sealing needs 32 bytes that are used once: the caller of this module
//! supplies them. (`keep` draws them from the operating system.) The
//! X448 key (`L`) and the HPKE cipher codes (`4F` family) are carried and
//! not computed: no reference names the HPKE suite.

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
    if !matches!(family, 'C' | 'D' | 'E') {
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
