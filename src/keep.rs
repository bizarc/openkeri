//! Key keeping: where a controller's keys come from, and how they are held.
//!
//! A [`Sequence`] stretches one salt of 128 bits into every key of an
//! identifier, so the controller can make any of them again from the salt
//! alone: the keys in use, the next keys it has committed to and keeps
//! secret, and keys it erased after a rotation. The derivation is keripy's:
//! Argon2id over a path, with the salt, at one of keripy's cost tiers. The
//! path is a stem, the number of the rotation and the number of the key, the
//! numbers in hex; with no stem given, the stem is the number of the
//! sequence among those the keeper has made.
//!
//! A [`Keeper`] holds the salt, the place each identifier has reached in its
//! sequence, and the seed of each key in use. It makes the keys of an
//! inception and of each rotation, signs with them, and erases the seeds a
//! rotation retires. Keys can also be made at random, and then only the
//! keeper's record reproduces them.
//!
//! **At rest.** Under [`Keeper::protect`] every secret the keeper holds, the
//! salts and the seeds, is a sealed box cipher to one key pair: the keeper's
//! authentication and encryption identifier (`aeid`), a key that cannot
//! rotate. The seed of that key opens them; the keeper has it in memory
//! only, and [`Keeper::export`], the form to store, never holds it. It
//! belongs on another device, or comes from a passcode ([`passcode`]).
//! [`Keeper::import`] takes the stored form back and refuses a seed that is
//! not the `aeid`'s. This crate stores nothing: the caller writes the
//! exported form where it keeps things.
//!
//! Randomness comes from the operating system (feature `entropy`), or from
//! a source the caller gives ([`Keeper::with_source`]).
//!
//! **Keys from a passkey.** A [`Derived`] makes the keys of an identifier
//! from a secret of 32 bytes or more with HKDF-SHA-256 (feature `hkdf`): the
//! output of a passkey's PRF extension, or a recovery code. A browser makes
//! the same keys with WebCrypto, so the secret does not leave the device the
//! passkey unlocks. An identifier made so commits to two next keys with a
//! next threshold of 1: the passkey's next key, and a recovery key that a
//! recovery code makes ([`RECOVERY_STEM`]). Either one can rotate the
//! identifier alone. A rotation that reveals only the recovery key moves the
//! identifier to keys the holder chooses, such as those of another wallet.

use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

use serde_json::{json, Value};

use crate::cesr::{self, IndexedSignature};
use crate::error::{err, Error, Result};
use crate::keys::{self, Algorithm, Signer};
use crate::salt::{self, Tier};
use crate::store::{Change, Persist, Saved, Store};

/// A source of random bytes.
pub type Source = Box<dyn FnMut(&mut [u8]) -> Result<()>>;

/// Fills `bytes` from the operating system's source of randomness.
#[cfg(feature = "entropy")]
pub fn entropy(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes)
        .map_err(|e| Error(format!("the operating system gave no random bytes: {e}")))
}

#[cfg(not(feature = "entropy"))]
pub fn entropy(_bytes: &mut [u8]) -> Result<()> {
    err("this build leaves out the operating system's randomness (feature 'entropy'): give the keeper a source")
}

/// A new salt of 128 bits from the operating system, as a `0A` primitive.
pub fn new_salt() -> Result<String> {
    let mut raw = [0u8; 16];
    entropy(&mut raw)?;
    cesr::encode(salt::SALT, &raw)
}

fn tier_name(tier: Tier) -> &'static str {
    match tier {
        Tier::Low => "low",
        Tier::Medium => "med",
        Tier::High => "high",
        Tier::Test => "test",
    }
}

fn tier_of(name: &str) -> Result<Tier> {
    Ok(match name {
        "low" => Tier::Low,
        "med" => Tier::Medium,
        "high" => Tier::High,
        "test" => Tier::Test,
        other => return err(format!("'{other}' is not a cost tier")),
    })
}

/// A key pair with the primitive of its seed.
pub struct Made {
    pub signer: Signer,
    /// The seed as a primitive (`A...` for Ed25519). It is the private key: keep it secret. It
    /// is wiped when dropped.
    pub seed: Zeroizing<String>,
}

fn made(algorithm: Algorithm, raw: &[u8], transferable: bool) -> Result<Made> {
    Ok(Made {
        signer: Signer::new(algorithm, raw, transferable)?,
        seed: Zeroizing::new(cesr::encode(algorithm.seed_code(), raw)?),
    })
}

/// The keys of one identifier, stretched from a salt.
#[derive(Clone)]
pub struct Sequence {
    salt: Zeroizing<Vec<u8>>,
    stem: String,
    tier: Tier,
    algorithm: Algorithm,
}

impl Sequence {
    /// The sequence of this salt (a `0A` primitive) under a stem. Two sequences of one salt
    /// with different stems share no key.
    pub fn new(salt: &str, stem: &str, tier: Tier) -> Result<Self> {
        Ok(Self {
            salt: salt::raw(salt)?,
            stem: stem.to_string(),
            tier,
            algorithm: Algorithm::Ed25519,
        })
    }

    /// The same sequence with keys of another algorithm.
    pub fn of(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// The path of a key: the stem, the number of the rotation that brings the key into use,
    /// and the number of the key in the sequence, both in hex.
    pub fn path(&self, ridx: u128, kidx: u128) -> String {
        format!("{}{ridx:x}{kidx:x}", self.stem)
    }

    /// The key at a place in the sequence.
    pub fn key(&self, ridx: u128, kidx: u128, transferable: bool) -> Result<Made> {
        at_path(
            &self.salt,
            &self.path(ridx, kidx),
            self.tier,
            self.algorithm,
            transferable,
        )
    }

    /// `count` keys of one rotation, from `kidx` on.
    pub fn keys(
        &self,
        ridx: u128,
        kidx: u128,
        count: usize,
        transferable: bool,
    ) -> Result<Vec<Made>> {
        (0..count as u128)
            .map(|i| self.key(ridx, kidx + i, transferable))
            .collect()
    }
}

/// The key a salt gives at a path: 32 bytes stretched, as the seed.
pub fn at_path(
    salt: &[u8],
    path: &str,
    tier: Tier,
    algorithm: Algorithm,
    transferable: bool,
) -> Result<Made> {
    made(
        algorithm,
        &salt::stretch(salt, path, tier, 32)?,
        transferable,
    )
}

/// The key pair a passcode gives, as keripy derives it: the first 21 characters of the
/// passcode, which are Base64 URL-safe characters, make a salt, and the salt is stretched at the
/// empty path. Gives the seed and the public key, a key that cannot rotate: the pair that
/// [`Keeper::protect`] and [`Keeper::import`] take.
pub fn passcode(passcode: &str, tier: Tier) -> Result<(Zeroizing<String>, String)> {
    if passcode.len() < 21 || !passcode.is_char_boundary(21) {
        return err("a passcode has at least 21 characters");
    }
    let salt = salt::raw(&format!("0AA{}", &passcode[..21]))?;
    let made = at_path(&salt, "", tier, Algorithm::Ed25519, false)?;
    Ok((made.seed, made.signer.public_key()))
}

/// The stem of the keys a passkey's secret gives: its signing keys and its next keys.
pub const PASSKEY_STEM: &str = "keri-passkey-v1";

/// The stem of a recovery key: a key made from a recovery code, held apart from any device,
/// and committed to as a next key.
pub const RECOVERY_STEM: &str = "keri-recovery-v1";

/// HKDF with SHA-256 (RFC 5869): `length` bytes from a secret, a salt and an info string.
#[cfg(feature = "hkdf")]
pub fn hkdf_sha256(
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    if length > 255 * 32 {
        return err("HKDF with SHA-256 gives at most 8160 bytes");
    }
    let keyed = |key: &[u8]| {
        HmacSha256::new_from_slice(key).map_err(|e| Error(format!("HMAC refused its key: {e}")))
    };
    let mut extract = keyed(salt)?;
    extract.update(secret);
    let prk = Zeroizing::new(extract.finalize().into_bytes().to_vec());
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    let mut block = Zeroizing::new(Vec::new());
    let mut counter = 1u8;
    while out.len() < length {
        let mut expand = keyed(&prk)?;
        expand.update(&block);
        expand.update(info);
        expand.update(&[counter]);
        *block = expand.finalize().into_bytes().to_vec();
        let take = (length - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.wrapping_add(1);
    }
    Ok(out)
}

/// The keys of one identifier, derived from a secret of at least 32 bytes with HKDF-SHA-256:
/// the output of a passkey's PRF extension, or a recovery code.
///
/// The seed of the key at rotation `ridx` and place `kidx` is 32 bytes of HKDF-SHA-256 with
/// the secret as the input key, an empty salt, and the path `{stem}/{ridx}/{kidx}` (the numbers
/// in decimal) in UTF-8 as the info. A browser makes the same seed with WebCrypto:
/// `deriveBits({name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info}, key, 256)`.
/// Unlike [`Sequence`], no Argon2id step is needed: the secret is already uniformly random.
#[cfg(feature = "hkdf")]
#[derive(Clone)]
pub struct Derived {
    secret: Zeroizing<Vec<u8>>,
    stem: String,
    algorithm: Algorithm,
}

#[cfg(feature = "hkdf")]
impl Derived {
    /// The keys of a secret under a stem, such as [`PASSKEY_STEM`] or [`RECOVERY_STEM`]. Two
    /// stems of one secret share no key.
    pub fn new(secret: &[u8], stem: &str) -> Result<Self> {
        if secret.len() < 32 {
            return err("a secret to derive keys from has at least 32 bytes");
        }
        if stem.is_empty() || stem.contains('/') {
            return err("a stem is not empty and holds no '/'");
        }
        Ok(Self {
            secret: Zeroizing::new(secret.to_vec()),
            stem: stem.to_string(),
            algorithm: Algorithm::Ed25519,
        })
    }

    /// The same keys made for another algorithm.
    pub fn of(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// The path of a key, which is the HKDF info: the stem, the rotation and the place.
    pub fn path(&self, ridx: u128, kidx: u128) -> String {
        format!("{}/{ridx}/{kidx}", self.stem)
    }

    /// The key at a place.
    pub fn key(&self, ridx: u128, kidx: u128, transferable: bool) -> Result<Made> {
        let seed = hkdf_sha256(&self.secret, &[], self.path(ridx, kidx).as_bytes(), 32)?;
        made(self.algorithm, &seed, transferable)
    }

    /// `count` keys of one rotation, from `kidx` on.
    pub fn keys(
        &self,
        ridx: u128,
        kidx: u128,
        count: usize,
        transferable: bool,
    ) -> Result<Vec<Made>> {
        (0..count as u128)
            .map(|i| self.key(ridx, kidx + i, transferable))
            .collect()
    }
}

/// A rotation that one committed next key makes alone: the recovery key moves an identifier to
/// keys its holder chooses. The revealed key becomes the one signing key, at place 0, and
/// signs with the index of its digest in the prior next-key list. The rotation commits to
/// `next` under `next_threshold`, and keeps the witnesses and their threshold.
///
/// Refuses a key the identifier did not commit to, and a key that alone does not meet the
/// prior next threshold. The revealed key is in use after this rotation, so the holder rotates
/// again, with a key of `next`, before the recovery code is out of their hands.
pub fn exit_rotation(
    revealed: &Made,
    state: &crate::kel::KeyState,
    next: Vec<String>,
    next_threshold: crate::threshold::Threshold,
    format: crate::event::Format,
) -> Result<crate::event::Message> {
    use crate::event::{self, Message, Rotation};
    use crate::threshold::Threshold;
    if !state.transferable() {
        return err("the identifier can no longer rotate");
    }
    let key = revealed.signer.public_key();
    let mut place = None;
    for (i, commitment) in state.next.iter().enumerate() {
        if crate::digest::holds(commitment, key.as_bytes())? {
            place = Some(i as u32);
            break;
        }
    }
    let Some(place) = place else {
        return err("the key is not one of the next keys the identifier committed to");
    };
    if !state.next_threshold.satisfied_by(&[place]) {
        return err("the key alone does not meet the identifier's next threshold");
    }
    let rotation = event::rotate_as(
        &Rotation {
            pre: state.pre.clone(),
            sn: state.sn + 1,
            prior: state.said.clone(),
            keys: vec![key],
            threshold: Threshold::Simple(1),
            next,
            next_threshold,
            witness_threshold: state.witness_threshold,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: state.delegator.is_some(),
            config: vec![],
        },
        format,
    )?;
    let signature = IndexedSignature {
        index: 0,
        ondex: Some(place),
        raw: revealed.signer.sign(&rotation.raw),
        algorithm: revealed.signer.algorithm(),
    };
    Ok(Message::new(rotation, vec![signature]))
}

/// The sequence numbers a recovery rotation of the identifier whose log is `kel` can have: from
/// just after its last establishment event to the end of its log. A rotation at the end
/// supersedes nothing. A rotation at an earlier one supersedes the interactions from there on
/// (KERI, rule A0: "Any rotation event may supersede an interaction event at the same `sn` where
/// that interaction event is not before any other rotation event"). Its prior digest is that of
/// the event before it: build it on [`Kel::state_at`](crate::kel::Kel::state_at) of the sequence
/// number before.
///
/// Where the log holds two versions of an event after its last establishment event, the places
/// end at that event's sequence number. A rotation there or earlier supersedes both versions, so
/// every validator takes it, whichever version it saw first. A rotation later would build on the
/// version this log took first, and a validator that took the other would not take it. Refuses
/// a log where no place is left: one with two versions at or before its last establishment
/// event, or one that can no longer rotate.
pub fn recovery_places(kel: &crate::kel::Kel) -> Result<std::ops::RangeInclusive<u128>> {
    let Some(state) = kel.state() else {
        return err("the log holds no events");
    };
    if !state.transferable() {
        return err("the identifier can no longer rotate");
    }
    let from = state.last_establishment + 1;
    let fork = kel.forks()?.iter().filter_map(|m| m.event.sn().ok()).min();
    match fork {
        Some(at) if at < from => err(format!(
            "the log holds two versions of the event at sequence number {at}, at or before its last establishment event at {}: no rotation can supersede both",
            state.last_establishment
        )),
        Some(at) => Ok(from..=at.min(state.sn + 1)),
        None => Ok(from..=state.sn + 1),
    }
}

/// How the keys of an identifier are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// Stretched from a salt: any key can be made again.
    Salty,
    /// At random: only the stored seed gives a key back.
    Randy,
}

/// The public keys of one rotation, and their place in the sequence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lot {
    pub keys: Vec<String>,
    pub ridx: u128,
    pub kidx: u128,
}

/// What the keeper knows of one identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The number of the identifier's sequence among those the keeper made.
    pub pidx: u128,
    pub algo: Algo,
    /// The salt of the sequence as held: a cipher under protection.
    salt: String,
    pub stem: String,
    pub tier: Tier,
    /// The keys the last rotation retired, the keys in use, and the next keys.
    pub old: Lot,
    pub new: Lot,
    pub next: Lot,
}

/// What an inception or a rotation hands to the event: the signing keys, and the digests of the
/// next keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub keys: Vec<String>,
    pub next: Vec<String>,
}

/// The terms of a new identifier's keys.
#[derive(Debug, Clone)]
pub struct Terms<'a> {
    /// How many signing keys, and how many next keys. No next keys makes an identifier that
    /// cannot rotate.
    pub count: usize,
    pub next_count: usize,
    pub algo: Algo,
    /// A stem for the sequence, in place of the sequence's number.
    pub stem: Option<&'a str>,
    /// A salt for this identifier alone, in place of the keeper's.
    pub salt: Option<&'a str>,
    pub transferable: bool,
    pub algorithm: Algorithm,
}

impl Default for Terms<'_> {
    fn default() -> Self {
        Self {
            count: 1,
            next_count: 1,
            algo: Algo::Salty,
            stem: None,
            salt: None,
            transferable: true,
            algorithm: Algorithm::Ed25519,
        }
    }
}

/// The keys of a controller's identifiers. Every secret it holds in the clear (its seed, and
/// its salts and seeds where it is not under protection) is wiped when it is dropped.
pub struct Keeper {
    aeid: String,
    seed: Option<Zeroizing<String>>,
    pidx: u128,
    salt: String,
    tier: Tier,
    records: BTreeMap<String, Record>,
    /// Per public key, its seed as held: a cipher under protection.
    secrets: BTreeMap<String, String>,
    source: Source,
}

#[cfg(feature = "x25519")]
fn seal(aeid: &str, secret: &str, source: &mut Source) -> Result<String> {
    let mut once = [0u8; 32];
    source(&mut once)?;
    crate::cipher::encrypt_secret(
        &crate::cipher::public_from_signing_key(aeid)?,
        secret,
        &once,
    )
}

#[cfg(feature = "x25519")]
fn open(seed: &str, cipher: &str) -> Result<Zeroizing<String>> {
    let plain = crate::cipher::decrypt(cipher, &crate::cipher::private_from_seed(seed)?)?;
    match std::str::from_utf8(&plain) {
        Ok(text) => Ok(Zeroizing::new(text.to_string())),
        Err(_) => err("the cipher does not hold a primitive"),
    }
}

#[cfg(not(feature = "x25519"))]
fn seal(_aeid: &str, _secret: &str, _source: &mut Source) -> Result<String> {
    err("this build leaves out X25519, so it encrypts nothing (feature 'x25519')")
}

#[cfg(not(feature = "x25519"))]
fn open(_seed: &str, _cipher: &str) -> Result<Zeroizing<String>> {
    err("this build leaves out X25519, so it decrypts nothing (feature 'x25519')")
}

/// Whether `seed` is the seed of the key `aeid`.
fn seed_of(aeid: &str, seed: &str) -> bool {
    Signer::from_qb64(seed, false).is_ok_and(|s| s.public_key() == aeid)
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.salt.zeroize();
        for held in self.secrets.values_mut() {
            held.zeroize();
        }
        for record in self.records.values_mut() {
            record.salt.zeroize();
        }
    }
}

impl Keeper {
    /// A keeper with this salt (a `0A` primitive), or with a new one from the operating system.
    pub fn new(salt: Option<&str>, tier: Tier) -> Result<Self> {
        Self::with_source(salt, tier, Box::new(entropy))
    }

    /// The same, drawing its randomness from `source`.
    pub fn with_source(salt: Option<&str>, tier: Tier, mut source: Source) -> Result<Self> {
        let salt = match salt {
            Some(salt) => {
                salt::raw(salt)?;
                salt.to_string()
            }
            None => {
                let mut raw = [0u8; 16];
                source(&mut raw)?;
                cesr::encode(salt::SALT, &raw)?
            }
        };
        Ok(Self {
            aeid: String::new(),
            seed: None,
            pidx: 0,
            salt,
            tier,
            records: BTreeMap::new(),
            secrets: BTreeMap::new(),
            source,
        })
    }

    /// The identifier every secret is encrypted to, or the empty text where the keeper holds
    /// its secrets in the clear.
    pub fn aeid(&self) -> &str {
        &self.aeid
    }

    /// The number the next sequence will have.
    pub fn pidx(&self) -> u128 {
        self.pidx
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    pub fn record(&self, pre: &str) -> Option<&Record> {
        self.records.get(pre)
    }

    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.records.keys()
    }

    fn hold(&mut self, secret: &str) -> Result<String> {
        if self.aeid.is_empty() {
            return Ok(secret.to_string());
        }
        seal(&self.aeid, secret, &mut self.source)
    }

    fn reveal(&self, held: &str) -> Result<Zeroizing<String>> {
        if self.aeid.is_empty() {
            return Ok(Zeroizing::new(held.to_string()));
        }
        match &self.seed {
            Some(seed) => open(seed, held),
            None => err("the keeper's secrets are encrypted and it has no seed to open them"),
        }
    }

    /// The keeper's own salt. It is wiped when dropped.
    pub fn salt(&self) -> Result<Zeroizing<String>> {
        self.reveal(&self.salt)
    }

    /// Encrypts every secret to the key pair of `seed`, a seed primitive whose key that cannot
    /// rotate becomes the keeper's `aeid`. A keeper already under protection moves to the new
    /// pair. The seed stays in memory only.
    pub fn protect(&mut self, seed: &str) -> Result<()> {
        let aeid = Signer::from_qb64(seed, false)?.public_key();
        self.recrypt(aeid, Some(Zeroizing::new(seed.to_string())))
    }

    /// Decrypts every secret: the keeper holds them in the clear again.
    pub fn unprotect(&mut self) -> Result<()> {
        self.recrypt(String::new(), None)
    }

    fn recrypt(&mut self, aeid: String, seed: Option<Zeroizing<String>>) -> Result<()> {
        let salt = self.salt()?;
        let salts: Vec<(String, Zeroizing<String>)> = self
            .records
            .iter()
            .filter(|(_, r)| !r.salt.is_empty())
            .map(|(pre, r)| Ok((pre.clone(), self.reveal(&r.salt)?)))
            .collect::<Result<_>>()?;
        let seeds: Vec<(String, Zeroizing<String>)> = self
            .secrets
            .iter()
            .map(|(key, held)| Ok((key.clone(), self.reveal(held)?)))
            .collect::<Result<_>>()?;
        self.aeid = aeid;
        self.seed = seed;
        self.salt = self.hold(&salt)?;
        for (pre, salt) in salts {
            let held = self.hold(&salt)?;
            self.records.get_mut(&pre).expect("listed").salt = held;
        }
        for (key, seed) in seeds {
            let held = self.hold(&seed)?;
            self.secrets.insert(key, held);
        }
        Ok(())
    }

    fn store(&mut self, made: &[Made]) -> Result<Vec<String>> {
        made.iter()
            .map(|m| {
                let key = m.signer.public_key();
                let held = self.hold(&m.seed)?;
                self.secrets.insert(key.clone(), held);
                Ok(key)
            })
            .collect()
    }

    fn random(
        &mut self,
        count: usize,
        algorithm: Algorithm,
        transferable: bool,
    ) -> Result<Vec<Made>> {
        (0..count)
            .map(|_| {
                let mut raw = Zeroizing::new([0u8; 32]);
                (self.source)(&mut raw[..])?;
                made(algorithm, &raw[..], transferable)
            })
            .collect()
    }

    /// Makes the keys of a new identifier: its signing keys and its next keys. The record is
    /// kept under the first signing key until [`Keeper::rename`] gives it the identifier.
    pub fn incept(&mut self, terms: &Terms) -> Result<Keys> {
        if terms.count == 0 {
            return err("an identifier has at least one signing key");
        }
        let pidx = self.pidx;
        let stem = match terms.stem {
            Some(stem) if !stem.is_empty() => stem.to_string(),
            _ => format!("{pidx:x}"),
        };
        let (now, next, salt) = match terms.algo {
            Algo::Salty => {
                let salt = match terms.salt {
                    Some(salt) => Zeroizing::new(salt.to_string()),
                    None => self.salt()?,
                };
                let sequence = Sequence::new(&salt, &stem, self.tier)?.of(terms.algorithm);
                (
                    sequence.keys(0, 0, terms.count, terms.transferable)?,
                    sequence.keys(1, terms.count as u128, terms.next_count, terms.transferable)?,
                    salt,
                )
            }
            Algo::Randy => (
                self.random(terms.count, terms.algorithm, terms.transferable)?,
                self.random(terms.next_count, terms.algorithm, terms.transferable)?,
                Zeroizing::new(String::new()),
            ),
        };
        let pre = now[0].signer.public_key();
        if self.records.contains_key(&pre) {
            return err(format!("the keeper already holds the identifier {pre}"));
        }
        let salt = if salt.is_empty() {
            String::new()
        } else {
            self.hold(&salt)?
        };
        let keys = self.store(&now)?;
        let next_keys = self.store(&next)?;
        let digests = next_keys.iter().map(|k| keys::key_digest(k)).collect();
        self.records.insert(
            pre,
            Record {
                pidx,
                algo: terms.algo,
                salt,
                stem: terms.stem.unwrap_or("").to_string(),
                tier: self.tier,
                old: Lot::default(),
                new: Lot {
                    keys: keys.clone(),
                    ridx: 0,
                    kidx: 0,
                },
                next: Lot {
                    keys: next_keys,
                    ridx: 1,
                    kidx: terms.count as u128,
                },
            },
        );
        self.pidx += 1;
        Ok(Keys {
            keys,
            next: digests,
        })
    }

    /// Moves a record to the identifier its inception event gave.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        if old == new {
            return Ok(());
        }
        if !self.records.contains_key(old) {
            return err(format!("the keeper does not hold the identifier {old}"));
        }
        if self.records.contains_key(new) {
            return err(format!("the keeper already holds the identifier {new}"));
        }
        let record = self.records.remove(old).expect("held");
        self.records.insert(new.to_string(), record);
        Ok(())
    }

    /// Rotates an identifier's keys: the next keys come into use, `next_count` new next keys
    /// are made, and the seeds of the keys retired by the rotation before this one are erased.
    /// The keys this rotation retires are kept one rotation longer.
    pub fn rotate(&mut self, pre: &str, next_count: usize) -> Result<Keys> {
        let Some(record) = self.records.get(pre).cloned() else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        if record.next.keys.is_empty() {
            return err(format!(
                "the identifier {pre} has no next keys: it cannot rotate"
            ));
        }
        let (algorithm, transferable) = Algorithm::of_key(&record.next.keys[0])?;
        let ridx = record.next.ridx + 1;
        let kidx = record.next.kidx + record.next.keys.len() as u128;
        let fresh = match record.algo {
            Algo::Salty => {
                let stem = match record.stem.as_str() {
                    "" => format!("{:x}", record.pidx),
                    stem => stem.to_string(),
                };
                Sequence::new(&self.reveal(&record.salt)?, &stem, record.tier)?
                    .of(algorithm)
                    .keys(ridx, kidx, next_count, transferable)?
            }
            Algo::Randy => self.random(next_count, algorithm, transferable)?,
        };
        let next_keys = self.store(&fresh)?;
        for key in &record.old.keys {
            self.secrets.remove(key);
        }
        let digests = next_keys.iter().map(|k| keys::key_digest(k)).collect();
        let keys = record.next.keys.clone();
        self.records.insert(
            pre.to_string(),
            Record {
                old: record.new,
                new: record.next,
                next: Lot {
                    keys: next_keys,
                    ridx,
                    kidx,
                },
                ..record
            },
        );
        Ok(Keys {
            keys,
            next: digests,
        })
    }

    /// Puts the keys in use of the record `with` in use for the identifier `pre`, whose rotation
    /// names them as new signing keys: a rotation signed by next keys held elsewhere, as in the
    /// specification's custodial rotation. The record `with`, made by [`Keeper::incept`] with
    /// no next keys, is gone after. The keys retired are kept one rotation longer, as
    /// [`Keeper::rotate`] keeps them, and the seeds of any next keys the keeper held for `pre`
    /// are erased: call this only for an identifier that commits to keys held elsewhere.
    pub fn replace(&mut self, pre: &str, with: &str) -> Result<Keys> {
        if pre == with {
            return err("an identifier's keys are not replaced with themselves");
        }
        let Some(record) = self.records.get(pre).cloned() else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        let Some(fresh) = self.records.get(with).cloned() else {
            return err(format!("the keeper does not hold the identifier {with}"));
        };
        if !fresh.next.keys.is_empty() {
            return err(format!(
                "{with} has next keys: the keys that replace others are made with none"
            ));
        }
        self.records.remove(with);
        for key in record.old.keys.iter().chain(&record.next.keys) {
            self.secrets.remove(key);
        }
        let keys = fresh.new.keys.clone();
        self.records.insert(
            pre.to_string(),
            Record {
                old: record.new,
                ..fresh
            },
        );
        Ok(Keys { keys, next: vec![] })
    }

    /// Erases a record and every seed it names. Nothing makes keys made at random again.
    pub fn forget(&mut self, pre: &str) -> Result<()> {
        let Some(record) = self.records.remove(pre) else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        for lot in [&record.old, &record.new, &record.next] {
            for key in &lot.keys {
                if let Some(mut held) = self.secrets.remove(key) {
                    held.zeroize();
                }
            }
        }
        Ok(())
    }

    /// The signer of a public key the keeper holds.
    pub fn signer(&self, key: &str) -> Result<Signer> {
        let Some(held) = self.secrets.get(key) else {
            return err(format!("the keeper holds no seed for the key {key}"));
        };
        let (_, transferable) = Algorithm::of_key(key)?;
        Signer::from_qb64(&self.reveal(held)?, transferable)
    }

    /// Signs with the keys in use of an identifier, each signature with its key's place.
    pub fn sign(&self, pre: &str, message: &[u8]) -> Result<Vec<IndexedSignature>> {
        let Some(record) = self.records.get(pre) else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        self.sign_with(&record.new.keys, message)
    }

    /// Signs with the keys in use of an identifier, each signature with the places given for its
    /// key: its place in the event's key list, and its place in the prior next-key list, or none
    /// for a key the prior event did not commit to.
    pub fn sign_at(
        &self,
        pre: &str,
        message: &[u8],
        places: &[(u32, Option<u32>)],
    ) -> Result<Vec<IndexedSignature>> {
        let Some(record) = self.records.get(pre) else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        if places.len() != record.new.keys.len() {
            return err(format!(
                "{} places are given for {} keys in use",
                places.len(),
                record.new.keys.len()
            ));
        }
        let mut signatures = self.sign_with(&record.new.keys, message)?;
        for (signature, (index, ondex)) in signatures.iter_mut().zip(places) {
            signature.index = *index;
            signature.ondex = *ondex;
        }
        Ok(signatures)
    }

    /// Opens a sealed box made to one of the keys in use of an identifier
    /// ([`crate::cipher`]), as another party seals a secret to it. The plaintext is wiped when
    /// dropped.
    #[cfg(feature = "x25519")]
    pub fn decrypt(&self, pre: &str, cipher: &str) -> Result<Zeroizing<Vec<u8>>> {
        let Some(record) = self.records.get(pre) else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        for key in &record.new.keys {
            if let Ok(plain) = self.signer(key)?.decrypt(cipher) {
                return Ok(plain);
            }
        }
        err(format!("no key in use of {pre} opens the cipher"))
    }

    /// Signs with these public keys, each signature with its key's place in the list.
    pub fn sign_with(&self, keys: &[String], message: &[u8]) -> Result<Vec<IndexedSignature>> {
        keys.iter()
            .enumerate()
            .map(|(index, key)| Ok(self.signer(key)?.sign_indexed(message, index as u32)))
            .collect()
    }

    /// Makes again the keys of one rotation of an identifier whose keys come from a salt,
    /// whether or not the keeper still holds their seeds: `count` keys from `kidx` on.
    pub fn reproduce(&self, pre: &str, ridx: u128, kidx: u128, count: usize) -> Result<Vec<Made>> {
        let Some(record) = self.records.get(pre) else {
            return err(format!("the keeper does not hold the identifier {pre}"));
        };
        if record.algo != Algo::Salty {
            return err("keys made at random come back from their stored seeds only");
        }
        let (algorithm, transferable) = Algorithm::of_key(&record.new.keys[0])?;
        let stem = match record.stem.as_str() {
            "" => format!("{:x}", record.pidx),
            stem => stem.to_string(),
        };
        Sequence::new(&self.reveal(&record.salt)?, &stem, record.tier)?
            .of(algorithm)
            .keys(ridx, kidx, count, transferable)
    }

    /// The keeper as it is stored. Under protection every salt and seed in it is a cipher; the
    /// seed that opens them is not in it.
    pub fn export(&self) -> Value {
        let lot = |l: &Lot| json!({ "keys": l.keys, "ridx": format!("{:x}", l.ridx), "kidx": format!("{:x}", l.kidx) });
        let records: serde_json::Map<String, Value> = self
            .records
            .iter()
            .map(|(pre, r)| {
                let record = json!({
                    "pidx": format!("{:x}", r.pidx),
                    "algo": match r.algo { Algo::Salty => "salty", Algo::Randy => "randy" },
                    "salt": r.salt,
                    "stem": r.stem,
                    "tier": tier_name(r.tier),
                    "old": lot(&r.old),
                    "new": lot(&r.new),
                    "nxt": lot(&r.next),
                });
                (pre.clone(), record)
            })
            .collect();
        json!({
            "aeid": self.aeid,
            "pidx": format!("{:x}", self.pidx),
            "salt": self.salt,
            "tier": tier_name(self.tier),
            "prefixes": records,
            "secrets": self.secrets,
        })
    }

    /// A keeper from its stored form. Where the form is under protection, `seed` must be the
    /// seed of its `aeid`.
    pub fn import(stored: &Value, seed: Option<&str>) -> Result<Self> {
        Self::import_with(stored, seed, Box::new(entropy))
    }

    /// The same, drawing its randomness from `source`.
    pub fn import_with(stored: &Value, seed: Option<&str>, source: Source) -> Result<Self> {
        let bad = || Error("the stored form of the keeper is not well formed".into());
        let text = |v: &Value, label: &str| -> Result<String> {
            Ok(v.get(label)
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .to_string())
        };
        let number = |v: &Value, label: &str| -> Result<u128> {
            u128::from_str_radix(&text(v, label)?, 16).map_err(|_| bad())
        };
        let lot = |v: &Value, label: &str| -> Result<Lot> {
            let l = v.get(label).ok_or_else(bad)?;
            let keys = l.get("keys").and_then(Value::as_array).ok_or_else(bad)?;
            Ok(Lot {
                keys: keys
                    .iter()
                    .map(|k| Ok(k.as_str().ok_or_else(bad)?.to_string()))
                    .collect::<Result<_>>()?,
                ridx: number(l, "ridx")?,
                kidx: number(l, "kidx")?,
            })
        };
        let aeid = text(stored, "aeid")?;
        let seed = match (aeid.is_empty(), seed) {
            (true, _) => None,
            (false, Some(seed)) if seed_of(&aeid, seed) => Some(seed.to_string()),
            (false, Some(_)) => return err("the seed is not the seed of the keeper's aeid"),
            (false, None) => {
                return err("the keeper is under protection and needs the seed of its aeid")
            }
        };
        let mut records = BTreeMap::new();
        for (pre, r) in stored
            .get("prefixes")
            .and_then(Value::as_object)
            .ok_or_else(bad)?
        {
            records.insert(
                pre.clone(),
                Record {
                    pidx: number(r, "pidx")?,
                    algo: match text(r, "algo")?.as_str() {
                        "salty" => Algo::Salty,
                        "randy" => Algo::Randy,
                        _ => return Err(bad()),
                    },
                    salt: text(r, "salt")?,
                    stem: text(r, "stem")?,
                    tier: tier_of(&text(r, "tier")?)?,
                    old: lot(r, "old")?,
                    new: lot(r, "new")?,
                    next: lot(r, "nxt")?,
                },
            );
        }
        let secrets = stored
            .get("secrets")
            .and_then(Value::as_object)
            .ok_or_else(bad)?
            .iter()
            .map(|(key, held)| Ok((key.clone(), held.as_str().ok_or_else(bad)?.to_string())))
            .collect::<Result<_>>()?;
        let keeper = Self {
            aeid,
            seed: seed.map(Zeroizing::new),
            pidx: number(stored, "pidx")?,
            salt: text(stored, "salt")?,
            tier: tier_of(&text(stored, "tier")?)?,
            records,
            secrets,
            source,
        };
        // The seed opens what is held, or the form is not this keeper's.
        salt::raw(&keeper.salt()?)?;
        Ok(keeper)
    }
}

// ---- the store ----

const KEEPER: &str = "keep.keeper";

impl Persist for Keeper {
    /// The keeper is one record: the form [`Keeper::export`] gives. Under protection every
    /// salt and seed in it is a cipher.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let record = (b"keeper".to_vec(), self.export().to_string().into_bytes());
        Ok(saved.diff(KEEPER, vec![record]))
    }
}

impl Keeper {
    /// The keeper a store holds, where it holds one. Where the stored form is under
    /// protection, `seed` must be the seed of its `aeid`.
    pub fn open(store: &dyn Store, seed: Option<&str>) -> Result<Option<Self>> {
        let Some(value) = store.get(KEEPER, b"keeper")? else {
            return Ok(None);
        };
        let stored: Value = serde_json::from_slice(&value)
            .map_err(|_| Error("the stored form of the keeper is not JSON".into()))?;
        Self::import(&stored, seed).map(Some)
    }
}

/// The stand-ins a build without the operating system's randomness or X25519 has in their place:
/// each refuses, and says which feature it leaves out. CI runs these with no default features.
#[cfg(all(test, not(feature = "entropy"), not(feature = "x25519")))]
mod without_features {
    use super::*;

    #[test]
    fn a_build_without_entropy_gives_no_random_bytes() {
        let mut bytes = [7u8; 4];
        let refused = entropy(&mut bytes).unwrap_err().to_string();
        assert!(refused.contains("feature 'entropy'"), "{refused}");
        assert_eq!(bytes, [7u8; 4]);
        assert!(new_salt().is_err());
    }

    #[test]
    fn a_build_without_x25519_neither_seals_nor_opens() {
        let mut source: Source = Box::new(|b: &mut [u8]| {
            b.fill(1);
            Ok(())
        });
        let refused = seal("Cabc", "secret", &mut source).unwrap_err().to_string();
        assert!(
            refused.contains("encrypts nothing (feature 'x25519')"),
            "{refused}"
        );
        let refused = open("Aabc", "cipher").unwrap_err().to_string();
        assert!(
            refused.contains("decrypts nothing (feature 'x25519')"),
            "{refused}"
        );
    }
}
