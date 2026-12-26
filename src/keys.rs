//! Signing keys. A signer is made from a seed the caller supplies, so the
//! crate needs no source of randomness and the same seed gives the same key.
//! The code of a public key names its algorithm, and a signature is checked
//! with the algorithm of the key it is checked against.
//!
//! | algorithm | seed | key (transferable, not) | signature | feature |
//! |---|---|---|---|---|
//! | Ed25519 | `A` | `D`, `B` | `0B` | always |
//! | ECDSA secp256k1 | `J` | `1AAB`, `1AAA` | `0C` | `secp256k1` |
//! | ECDSA secp256r1 | `Q` | `1AAJ`, `1AAI` | `0I` | `secp256r1` |
//! | Ed448 | none: see below | `1AAD`, `1AAC` | `1AAE` | `ed448` |
//!
//! An ECDSA key is the 33 bytes of its compressed point, and an ECDSA
//! signature is the 64 bytes of `r` and `s` over the SHA-256 digest of the
//! message.
//!
//! An Ed448 key is the 57 bytes of RFC 8032, and a signature its 114 bytes,
//! with no context and no prehash. An Ed448 signer is made from the 57 bytes
//! of the RFC's private key ([`Signer::new`]). The seed code `K` holds 56
//! bytes, and neither the specification nor keripy says how 56 bytes become
//! that key, so a `K` primitive is carried and makes no signer.
//!
//! # ML-DSA-65: an experiment, outside the version guarantees
//!
//! A build given both the feature `ml-dsa` and `--cfg openkeri_unstable` has a fifth
//! algorithm, ML-DSA-65 of FIPS 204:
//!
//! | algorithm | seed | key (transferable, not) | signature | indexed signature |
//! |---|---|---|---|---|
//! | ML-DSA-65 | `2AAC` | `2AAE`, `2AAD` | `1AAV` | `0G`, `0H`, `3G`, `3H` |
//!
//! **The codes are provisional.** They are those of keripy's development branch (2.1.0-dev4,
//! commit `6cef2311b7`). The CESR specification's tables have none of them and no release of
//! keripy has them; they have moved four times since August 2026 and may move again. A change
//! of them here is not a breaking change of this crate. An event on such a key is read today
//! by this crate with the flag and by keripy's development branch, and by nothing else: do not
//! make an identifier with one that is meant to last.
//!
//! Every other build refuses the codes, as it refuses any code its table does not have. The
//! flag is a `--cfg` beside the feature so that only whoever builds the final program can give
//! it (`RUSTFLAGS="--cfg openkeri_unstable"`): Cargo joins the features that every crate of a
//! build asks for, and no dependency can ask for a `--cfg`.
//!
//! A key is the 1,952 bytes of FIPS 204 and a signature its 3,309 bytes, and a key pair is made
//! from a 32-byte seed by the standard's key generation. A signature is the pure form with an
//! empty context. Signing is the deterministic variant the standard allows, so a signer needs
//! no randomness; a signature of the hedged variant verifies the same. The Trust Spanning
//! Protocol, Release 1.0, writes this signature under `1AAQ`, which keripy's table gives to the
//! Ed448 seed: that code is not in this crate's table.
//!
//! A [`Signer`] holds its key in memory. [`Sign`] is what a witness and a
//! watcher ask of a key, so that it may sit elsewhere, such as in a key
//! service or a hardware module.

use ed25519_dalek::{Signer as _, Verifier as _};
use zeroize::ZeroizeOnDrop;

use crate::cesr::{self, IndexedSignature};
use crate::digest;
use crate::error::{err, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    #[default]
    Ed25519,
    Secp256k1,
    Secp256r1,
    Ed448,
    /// An experiment: see the module's text. Absent from a build without the flag.
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    MlDsa65,
}

impl Algorithm {
    #[cfg(not(all(openkeri_unstable, feature = "ml-dsa")))]
    pub const ALL: [Algorithm; 4] = [
        Algorithm::Ed25519,
        Algorithm::Secp256k1,
        Algorithm::Secp256r1,
        Algorithm::Ed448,
    ];

    /// With the experiment built, ML-DSA-65 is the fifth.
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    pub const ALL: [Algorithm; 5] = [
        Algorithm::Ed25519,
        Algorithm::Secp256k1,
        Algorithm::Secp256r1,
        Algorithm::Ed448,
        Algorithm::MlDsa65,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::Secp256k1 => "ECDSA secp256k1",
            Algorithm::Secp256r1 => "ECDSA secp256r1",
            Algorithm::Ed448 => "Ed448",
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Algorithm::MlDsa65 => "ML-DSA-65",
        }
    }

    pub fn seed_code(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "A",
            Algorithm::Secp256k1 => "J",
            Algorithm::Secp256r1 => "Q",
            Algorithm::Ed448 => "K",
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Algorithm::MlDsa65 => "2AAC",
        }
    }

    /// The code of a public key: of an identifier that can rotate, or of one that cannot.
    pub fn key_code(self, transferable: bool) -> &'static str {
        match (self, transferable) {
            (Algorithm::Ed25519, true) => "D",
            (Algorithm::Ed25519, false) => "B",
            (Algorithm::Secp256k1, true) => "1AAB",
            (Algorithm::Secp256k1, false) => "1AAA",
            (Algorithm::Secp256r1, true) => "1AAJ",
            (Algorithm::Secp256r1, false) => "1AAI",
            (Algorithm::Ed448, true) => "1AAD",
            (Algorithm::Ed448, false) => "1AAC",
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            (Algorithm::MlDsa65, true) => "2AAE",
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            (Algorithm::MlDsa65, false) => "2AAD",
        }
    }

    pub fn signature_code(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "0B",
            Algorithm::Secp256k1 => "0C",
            Algorithm::Secp256r1 => "0I",
            Algorithm::Ed448 => "1AAE",
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Algorithm::MlDsa65 => "1AAV",
        }
    }

    /// The indexed signature codes: both indices the same, current only, and the large form of each.
    pub fn indexed_codes(self) -> [&'static str; 4] {
        match self {
            Algorithm::Ed25519 => ["A", "B", "2A", "2B"],
            Algorithm::Secp256k1 => ["C", "D", "2C", "2D"],
            // keripy's codes; the specification's table lists none for this curve.
            Algorithm::Secp256r1 => ["E", "F", "2E", "2F"],
            Algorithm::Ed448 => ["0A", "0B", "3A", "3B"],
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Algorithm::MlDsa65 => ["0G", "0H", "3G", "3H"],
        }
    }

    /// The algorithm of a public key primitive, and whether its identifier can rotate.
    pub fn of_key(key: &str) -> Result<(Self, bool)> {
        for algorithm in Self::ALL {
            for transferable in [true, false] {
                let code = algorithm.key_code(transferable);
                // A one-character code must not match the head of a four-character one.
                let head = if key.starts_with(['1', '2', '3']) {
                    4
                } else {
                    1
                };
                if key.get(..head) == Some(code) {
                    return Ok((algorithm, transferable));
                }
            }
        }
        // No more of it than a code, since a seed may have been given for a key.
        err(format!(
            "'{}' does not start a public key code",
            key.chars().next().unwrap_or_default()
        ))
    }

    pub fn of_signature_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.signature_code() == code)
    }

    pub fn of_indexed_code(code: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.indexed_codes().contains(&code))
    }
}

/// Whether a public key primitive is of an identifier that can rotate.
pub fn is_transferable(key: &str) -> Result<bool> {
    Ok(Algorithm::of_key(key)?.1)
}

// With the other curves off, the boxed ML-DSA-65 key is far the smallest variant.
#[cfg_attr(
    all(openkeri_unstable, feature = "ml-dsa"),
    allow(clippy::large_enum_variant)
)]
enum Key {
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "secp256k1")]
    Secp256k1(k256::ecdsa::SigningKey),
    #[cfg(feature = "secp256r1")]
    Secp256r1(p256::ecdsa::SigningKey),
    #[cfg(feature = "ed448")]
    Ed448(Box<ed448_goldilocks_plus::SigningKey>),
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

/// A key pair held in memory. The private key is wiped when it is dropped, and the type has no
/// `Debug`, so nothing prints it.
pub struct Signer {
    key: Key,
    transferable: bool,
}

/// Each kind of key wipes itself when it is dropped, and this does not build where one does not.
impl ZeroizeOnDrop for Signer {}

const _: () = {
    const fn wiped<T: ZeroizeOnDrop>() {}
    wiped::<ed25519_dalek::SigningKey>();
    #[cfg(feature = "secp256k1")]
    wiped::<k256::ecdsa::SigningKey>();
    #[cfg(feature = "secp256r1")]
    wiped::<p256::ecdsa::SigningKey>();
    #[cfg(feature = "ed448")]
    wiped::<ed448_goldilocks_plus::SigningKey>();
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    wiped::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
};

fn not_built<T>(algorithm: Algorithm) -> Result<T> {
    err(format!(
        "{} is carried and not computed in this build",
        algorithm.name()
    ))
}

impl Signer {
    /// An Ed25519 signer.
    pub fn from_seed(seed: &[u8; 32], transferable: bool) -> Self {
        Self {
            key: Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)),
            transferable,
        }
    }

    /// A signer of the given algorithm from the bytes of its seed.
    pub fn new(algorithm: Algorithm, seed: &[u8], transferable: bool) -> Result<Self> {
        let bad = || {
            crate::Error(format!(
                "the bytes are not a seed of an {} key",
                algorithm.name()
            ))
        };
        let key = match algorithm {
            // The array is read where the caller holds it, and not copied.
            Algorithm::Ed25519 => {
                let seed: &[u8; 32] = seed.try_into().map_err(|_| bad())?;
                Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed))
            }
            #[cfg(feature = "secp256k1")]
            Algorithm::Secp256k1 => {
                Key::Secp256k1(k256::ecdsa::SigningKey::from_slice(seed).map_err(|_| bad())?)
            }
            #[cfg(feature = "secp256r1")]
            Algorithm::Secp256r1 => {
                Key::Secp256r1(p256::ecdsa::SigningKey::from_slice(seed).map_err(|_| bad())?)
            }
            #[cfg(feature = "ed448")]
            Algorithm::Ed448 => {
                let seed: &[u8; 57] = seed.try_into().map_err(|_| bad())?;
                Key::Ed448(Box::new(ed448_goldilocks_plus::SigningKey::from_bytes(
                    seed.into(),
                )))
            }
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Algorithm::MlDsa65 => {
                let seed: &[u8; 32] = seed.try_into().map_err(|_| bad())?;
                Key::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&(*seed).into())))
            }
            #[allow(unreachable_patterns)]
            other => return not_built(other),
        };
        Ok(Self { key, transferable })
    }

    /// A signer from a seed primitive (`A...`, `J...` or `Q...`). An Ed448 seed primitive
    /// (`K...`) makes none: its 56 bytes are not the 57 of an Ed448 private key.
    pub fn from_qb64(seed: &str, transferable: bool) -> Result<Self> {
        let (code, raw) = cesr::decode(seed)?;
        let raw = zeroize::Zeroizing::new(raw);
        if code == Algorithm::Ed448.seed_code() {
            return err("an Ed448 seed primitive is carried and makes no signer");
        }
        match Algorithm::ALL.into_iter().find(|a| a.seed_code() == code) {
            Some(algorithm) => Self::new(algorithm, &raw, transferable),
            None => err(format!("'{code}' is not the code of a signing seed")),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match self.key {
            Key::Ed25519(_) => Algorithm::Ed25519,
            #[cfg(feature = "secp256k1")]
            Key::Secp256k1(_) => Algorithm::Secp256k1,
            #[cfg(feature = "secp256r1")]
            Key::Secp256r1(_) => Algorithm::Secp256r1,
            #[cfg(feature = "ed448")]
            Key::Ed448(_) => Algorithm::Ed448,
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Key::MlDsa65(_) => Algorithm::MlDsa65,
        }
    }

    /// The public key as a primitive, under the code for an identifier that can or cannot rotate.
    pub fn public_key(&self) -> String {
        let raw = match &self.key {
            Key::Ed25519(key) => key.verifying_key().as_bytes().to_vec(),
            #[cfg(feature = "secp256k1")]
            Key::Secp256k1(key) => key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            #[cfg(feature = "secp256r1")]
            Key::Secp256r1(key) => key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            #[cfg(feature = "ed448")]
            Key::Ed448(key) => key.verifying_key().as_bytes().to_vec(),
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Key::MlDsa65(key) => {
                let public: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65> = (**key).as_ref();
                public.encode().to_vec()
            }
        };
        cesr::encode(self.algorithm().key_code(self.transferable), &raw)
            .expect("a public key fits its code")
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
            #[cfg(feature = "secp256k1")]
            Key::Secp256k1(key) => {
                let signature: k256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            #[cfg(feature = "secp256r1")]
            Key::Secp256r1(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            #[cfg(feature = "ed448")]
            Key::Ed448(key) => key.sign_raw(message).to_bytes().to_vec(),
            // The deterministic variant of FIPS 204, with an empty context: the same key and
            // message give the same signature, as with every other algorithm here. The crate
            // gives an error only after 13,107 attempts of its rejection sampling have all
            // failed; each succeeds about one time in five, so that is never.
            #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
            Key::MlDsa65(key) => ml_dsa::Signer::try_sign(&**key, message)
                .expect("the rejection sampling of ML-DSA finds a signature")
                .encode()
                .to_vec(),
        }
    }

    /// The signature as a primitive, under the signature code of the algorithm.
    pub fn sign_qb64(&self, message: &[u8]) -> String {
        cesr::encode(self.algorithm().signature_code(), &self.sign(message))
            .expect("a signature fits its code")
    }

    /// A signature with its key's index, the same in this event's keys and in the prior next-key list.
    pub fn sign_indexed(&self, message: &[u8], index: u32) -> IndexedSignature {
        IndexedSignature {
            algorithm: self.algorithm(),
            ..IndexedSignature::both(index, self.sign(message))
        }
    }

    /// Opens a sealed box made to the X25519 key that goes with this Ed25519 key
    /// ([`crate::cipher`]), as a witness opens the secrets it keeps. The seed never leaves the
    /// signer, and the plaintext is wiped when dropped. Only an Ed25519 key has such a twin.
    #[cfg(feature = "x25519")]
    pub fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        #[allow(unreachable_patterns)]
        let seed = match &self.key {
            Key::Ed25519(key) => zeroize::Zeroizing::new(cesr::encode(
                Algorithm::Ed25519.seed_code(),
                key.as_bytes(),
            )?),
            _ => return err("only an Ed25519 key opens a sealed box"),
        };
        let private = crate::cipher::private_from_seed(&seed)?;
        crate::cipher::decrypt(cipher, &private)
    }
}

/// A key that signs, wherever it is held. [`Signer`] holds one in memory; a key in a key service
/// or a hardware module is another implementation, and this crate ships none.
///
/// - **It may fail.** The error goes to whoever asked for the signature, and nothing goes out
///   unsigned: a witness holds the event and signs it when it is sent again
///   ([`crate::witness::Witness::witness`]).
///   The error's words go to whoever asked too, over HTTP as well, so they hold nothing private.
/// - **It may be slow, and it blocks.** The caller waits for the answer, and a service signs
///   under the lock of its state, so one signature is made at a time. An implementation that
///   reaches over a network sets its own limit on the time, and gives an error past it.
/// - **It is not believed.** Each signature a party asks for is verified against the public key
///   before it is used ([`signature_by`]).
pub trait Sign: Send + Sync {
    /// The public key as a primitive, under the code for an identifier that can or cannot
    /// rotate. It is the same each time and is given at once: an implementation reads it when
    /// it is made.
    fn public_key(&self) -> String;

    /// The signature over these bytes, raw: the bytes the algorithm's signature code carries,
    /// so an ECDSA signature is `r` and `s`, and not DER.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;

    /// Opens a sealed box made to the X25519 key that goes with this Ed25519 key, as
    /// [`Signer::decrypt`] does. Only a witness that requires codes asks for it; a key that
    /// does not have it is of no use to one.
    #[cfg(feature = "x25519")]
    fn decrypt(&self, _cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        err("this key opens no sealed box")
    }
}

impl Sign for Signer {
    fn public_key(&self) -> String {
        Signer::public_key(self)
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        Ok(Signer::sign(self, message))
    }
    #[cfg(feature = "x25519")]
    fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Signer::decrypt(self, cipher)
    }
}

impl<T: Sign + ?Sized> Sign for std::sync::Arc<T> {
    fn public_key(&self) -> String {
        (**self).public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(message)
    }
    #[cfg(feature = "x25519")]
    fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        (**self).decrypt(cipher)
    }
}

impl<T: Sign + ?Sized> Sign for Box<T> {
    fn public_key(&self) -> String {
        (**self).public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(message)
    }
    #[cfg(feature = "x25519")]
    fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        (**self).decrypt(cipher)
    }
}

/// The signature of `signer` over `message`, once it verifies against `key`, its public key. An
/// error where the signer fails, and where what it gives is not that key's signature.
pub fn signature_by(signer: &dyn Sign, key: &str, message: &[u8]) -> Result<Vec<u8>> {
    let signature = signer
        .sign(message)
        .map_err(|e| Error(format!("the key {key} did not sign: {e}")))?;
    match verify(key, message, &signature) {
        Ok(true) => Ok(signature),
        _ => err(format!(
            "what was given as a signature of the key {key} does not verify"
        )),
    }
}

/// [`signature_by`] as a primitive, under the signature code of the key's algorithm.
pub fn signature_text(signer: &dyn Sign, key: &str, message: &[u8]) -> Result<String> {
    let code = Algorithm::of_key(key)?.0.signature_code();
    cesr::encode(code, &signature_by(signer, key, message)?)
}

/// Why a party did not do what it was asked: what it was given does not hold, or its own key did
/// not sign, which is no fault of who asked, and may pass.
pub(crate) enum Fault {
    Refused(Error),
    Unsigned(Error),
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Refused(error) | Fault::Unsigned(error) => error,
        }
    }
}

/// A party's own key: one that cannot rotate, with its public key.
pub(crate) struct OwnKey {
    signer: Box<dyn Sign>,
    pub(crate) pre: String,
    algorithm: Algorithm,
}

impl OwnKey {
    /// The key, or an error that says `rule` where it can rotate.
    pub(crate) fn new(signer: Box<dyn Sign>, rule: &str) -> Result<Self> {
        let pre = signer.public_key();
        let (algorithm, transferable) = Algorithm::of_key(&pre)?;
        if transferable {
            return err(rule);
        }
        Ok(Self {
            signer,
            pre,
            algorithm,
        })
    }

    pub(crate) fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, Fault> {
        signature_by(self.signer.as_ref(), &self.pre, message).map_err(Fault::Unsigned)
    }

    pub(crate) fn sign_indexed(
        &self,
        message: &[u8],
        index: u32,
    ) -> std::result::Result<IndexedSignature, Fault> {
        Ok(IndexedSignature {
            algorithm: self.algorithm,
            ..IndexedSignature::both(index, self.sign(message)?)
        })
    }

    #[cfg(feature = "codes")]
    pub(crate) fn signer(&self) -> &dyn Sign {
        self.signer.as_ref()
    }
}

/// The Blake3-256 digest of a public key primitive, as the next-key list of an event commits to it.
pub fn key_digest(public_key: &str) -> String {
    cesr::digest(public_key.as_bytes())
}

/// The digest of a public key primitive by the algorithm a digest code names.
pub fn key_digest_as(code: &str, public_key: &str) -> Result<String> {
    digest::digest(code, public_key.as_bytes())
}

/// The two coordinates of an ECDSA public key primitive, 32 bytes each: the point the primitive
/// holds in its compressed form, written out in full. A JSON Web Key states a key on a curve
/// this way. A key of another algorithm has no such point and is an error, and so are bytes
/// that are no point of the curve.
pub fn point(public_key: &str) -> Result<([u8; 32], [u8; 32])> {
    let (algorithm, _) = Algorithm::of_key(public_key)?;
    let (_, raw) = cesr::decode(public_key)?;
    match algorithm {
        #[cfg(feature = "secp256k1")]
        Algorithm::Secp256k1 => coordinates(
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw)
                .ok()
                .map(|key| key.to_sec1_point(false).as_bytes().into()),
            algorithm,
        ),
        #[cfg(feature = "secp256r1")]
        Algorithm::Secp256r1 => coordinates(
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw)
                .ok()
                .map(|key| key.to_sec1_point(false).as_bytes().into()),
            algorithm,
        ),
        #[allow(unreachable_patterns)]
        Algorithm::Secp256k1 | Algorithm::Secp256r1 => {
            let _ = raw;
            not_built(algorithm)
        }
        other => err(format!(
            "an {} public key is not a point with two coordinates",
            other.name()
        )),
    }
}

/// The two coordinates in the full form of a point: one byte that names the form, then 32
/// bytes each. `None` is a key whose bytes were no point of the curve.
#[cfg(any(feature = "secp256k1", feature = "secp256r1"))]
fn coordinates(full: Option<Box<[u8]>>, algorithm: Algorithm) -> Result<([u8; 32], [u8; 32])> {
    full.as_deref()
        .and_then(|full| {
            let x = full.get(1..33)?.try_into().ok()?;
            let y = full.get(33..65)?.try_into().ok()?;
            (full.len() == 65).then_some((x, y))
        })
        .ok_or_else(|| {
            crate::Error(format!(
                "the bytes are not an {} public key",
                algorithm.name()
            ))
        })
}

/// Whether `signature` over `message` is by the key in the primitive `public_key`, by the
/// algorithm the key's code names.
pub fn verify(public_key: &str, message: &[u8], signature: &[u8]) -> Result<bool> {
    let (algorithm, _) = Algorithm::of_key(public_key)?;
    let (_, raw) = cesr::decode(public_key)?;
    let bad_key = || {
        crate::Error(format!(
            "the bytes are not an {} public key",
            algorithm.name()
        ))
    };
    let bad_signature =
        |size: usize| crate::Error(format!("an {} signature is {size} bytes", algorithm.name()));
    match algorithm {
        Algorithm::Ed25519 => {
            let key = ed25519_dalek::VerifyingKey::from_bytes(&raw.try_into().expect("32 bytes"))
                .map_err(|_| bad_key())?;
            let signature =
                ed25519_dalek::Signature::from_slice(signature).map_err(|_| bad_signature(64))?;
            Ok(key.verify(message, &signature).is_ok())
        }
        #[cfg(feature = "secp256k1")]
        Algorithm::Secp256k1 => {
            let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).map_err(|_| bad_key())?;
            let signature =
                k256::ecdsa::Signature::from_slice(signature).map_err(|_| bad_signature(64))?;
            Ok(key.verify(message, &signature).is_ok())
        }
        #[cfg(feature = "secp256r1")]
        Algorithm::Secp256r1 => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).map_err(|_| bad_key())?;
            let signature =
                p256::ecdsa::Signature::from_slice(signature).map_err(|_| bad_signature(64))?;
            Ok(key.verify(message, &signature).is_ok())
        }
        #[cfg(feature = "ed448")]
        Algorithm::Ed448 => {
            let raw: [u8; 57] = raw.try_into().map_err(|_| bad_key())?;
            let key =
                ed448_goldilocks_plus::VerifyingKey::from_bytes(&raw).map_err(|_| bad_key())?;
            let signature = ed448_goldilocks_plus::Signature::from_slice(signature)
                .map_err(|_| bad_signature(114))?;
            Ok(key.verify_raw(&signature, message).is_ok())
        }
        // FIPS 204's ML-DSA.Verify with an empty context. Any 1,952 bytes decode as a key
        // (pkDecode refuses none); a signature of another size, or one that sigDecode refuses,
        // is no signature of the key.
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        Algorithm::MlDsa65 => {
            let raw = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(raw.as_slice())
                .map_err(|_| bad_key())?;
            let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&raw);
            if signature.len() != 3309 {
                return Err(bad_signature(3309));
            }
            let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature) else {
                return Ok(false);
            };
            Ok(key.verify_with_context(message, &[], &signature))
        }
        #[allow(unreachable_patterns)]
        other => not_built(other),
    }
}
