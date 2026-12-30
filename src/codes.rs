//! Witness codes: time-based one-time passwords that let a controller's events count as local
//! at a witness, so only controllers the witness's operator admitted get receipts from it. The
//! scheme is the KERI Foundation's witness (`witopnet`, in keri-foundation/witness-hk), whose
//! client side is keripy's `kli witness authenticate` and the `auths` of its receipt client.
//!
//! 1. The operator admits an identifier ([`Codes::admit`]), out of the public's reach: on the
//!    witness's admission port, or by a reply it signs and posts to the witness
//!    ([`crate::endpoint::Endpoints::admission_reply`], [`Codes::apply`]), where the witness
//!    lists it among its operators.
//! 2. The controller posts its log to `POST /aids`. Where the identifier is admitted and its
//!    inception verifies, the witness makes a secret ([`Codes::issue`]), or takes the
//!    controller's own (the form's `secret`): 20
//!    random bytes written in base32, 32 characters, carried as the raw bytes of an Ed25519 seed
//!    primitive (`A...`). It keeps the secret sealed to its own key and answers with the secret
//!    sealed to the controller's first key (`totp`), and to each of its keys where it has more
//!    than one (`totps`), each a `P` cipher ([`crate::cipher::encrypt_secret`]).
//! 3. With each event the controller sends `Authorization: <code>#<date and time>`, the code
//!    being the RFC 6238 password of the secret at that time ([`password`]: HMAC-SHA-1, steps of
//!    30 seconds, 6 digits). [`Codes::check`] accepts it where the time is at most
//!    [`AGE`] seconds old and at most [`AHEAD`] ahead of the witness's clock. As in witopnet, a
//!    header can be used again within that time.
//!
//! Where codes are required ([`Codes::require`]), an event without a valid code is taken as
//! from a remote source: held, not signed ([`crate::witness::Witness::witness`]).

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::{ConditionallySelectable, ConstantTimeEq};

use crate::cesr;
use crate::cipher;
use crate::error::{err, Result};
use crate::keep;
use crate::keys::Sign;
use crate::store::{Change, Persist, Saved, Store};

/// The table of admitted identifiers: each identifier, with the date and time it was admitted.
pub const ADMITTED: &str = "witness.admitted";
/// The table of secrets: each identifier's secret, sealed to the witness's key.
pub const SECRETS: &str = "witness.codes";
/// The table of signed admissions acted on: each identifier, with the digest of the last
/// operator's reply ([`crate::endpoint::Endpoints::admission_reply`]) the witness acted on for it.
pub const APPLIED: &str = "witness.applied";
/// The seconds one password lasts.
pub const STEP: i128 = 30;
/// How old the time a header names may be, in seconds.
pub const AGE: i128 = 600;
/// How far the time a header names may be ahead of the witness's clock, in seconds.
pub const AHEAD: i128 = 60;

/// What a witness keeps for its codes: whether it requires them, the identifiers its operator
/// admitted, and their secrets.
#[derive(Debug, Default, Clone)]
pub struct Codes {
    required: bool,
    admitted: BTreeMap<String, String>,
    sealed: BTreeMap<String, String>,
    applied: BTreeMap<String, String>,
}

/// A secret, sealed to a controller's keys: the first key's cipher, and where the identifier
/// has more than one key, each key's in the order of its key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub totp: String,
    pub totps: Vec<String>,
}

impl Codes {
    /// What a store holds of the codes. Whether they are required is the operator's setting and
    /// not stored.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let text =
            |bytes: Vec<u8>| String::from_utf8(bytes).map_err(|e| crate::Error(e.to_string()));
        let mut codes = Self::default();
        for (key, value) in store.range(ADMITTED, &[])? {
            codes.admitted.insert(text(key)?, text(value)?);
        }
        for (key, value) in store.range(SECRETS, &[])? {
            codes.sealed.insert(text(key)?, text(value)?);
        }
        for (key, value) in store.range(APPLIED, &[])? {
            codes.applied.insert(text(key)?, text(value)?);
        }
        Ok(codes)
    }

    /// Sets whether events need a code to count as local.
    pub fn require(&mut self, required: bool) {
        self.required = required;
    }

    /// Whether events need a code to count as local.
    pub fn required(&self) -> bool {
        self.required
    }

    /// Admits an identifier, at the date and time `now`. Admitting it again changes nothing.
    pub fn admit(&mut self, pre: &str, now: &str) {
        self.admitted
            .entry(pre.to_string())
            .or_insert_with(|| now.to_string());
    }

    /// Withdraws an identifier, with its secret. Gives whether it was admitted.
    pub fn withdraw(&mut self, pre: &str) -> bool {
        self.sealed.remove(pre);
        self.admitted.remove(pre).is_some()
    }

    /// Acts on an operator's signed admission of `pre` (`admit`) or withdrawal of it, whose
    /// reply has the digest `said`. A reply already acted on changes nothing, so one withdrawn
    /// since on the admission port is not admitted again by an older reply. Gives whether it
    /// acted.
    pub fn apply(&mut self, pre: &str, said: &str, admit: bool, now: &str) -> bool {
        if self.applied.get(pre).map(String::as_str) == Some(said) {
            return false;
        }
        self.applied.insert(pre.to_string(), said.to_string());
        if admit {
            self.admit(pre, now);
        } else {
            self.withdraw(pre);
        }
        true
    }

    /// Whether the operator admitted the identifier.
    pub fn is_admitted(&self, pre: &str) -> bool {
        self.admitted.contains_key(pre)
    }

    /// The admitted identifiers, with the dates and times they were admitted.
    pub fn admitted(&self) -> impl Iterator<Item = (&str, &str)> {
        self.admitted
            .iter()
            .map(|(pre, at)| (pre.as_str(), at.as_str()))
    }

    /// Whether the identifier has a secret.
    pub fn has_secret(&self, pre: &str) -> bool {
        self.sealed.contains_key(pre)
    }

    /// Makes a secret for an admitted identifier, replacing any it had, and seals it to the
    /// witness's key `witness` (its identifier) and to the controller's `keys`, which must be
    /// Ed25519. `secret`, where given, is the controller's own: 32 characters of base32.
    pub fn issue(
        &mut self,
        witness: &str,
        pre: &str,
        keys: &[String],
        secret: Option<&str>,
    ) -> Result<Issued> {
        if !self.is_admitted(pre) {
            return err(format!("{pre} is not admitted at this witness"));
        }
        let Some(first) = keys.first() else {
            return err("the identifier has no keys");
        };
        let text = match secret {
            Some(given) => {
                drop(zeroize::Zeroizing::new(base32_decode(given)?));
                if given.len() != 32 {
                    return err("a secret is 32 characters of base32");
                }
                zeroize::Zeroizing::new(given.to_string())
            }
            None => {
                let mut raw = zeroize::Zeroizing::new([0u8; 20]);
                keep::entropy(&mut raw[..])?;
                zeroize::Zeroizing::new(base32_encode(&raw[..]))
            }
        };
        let seed = zeroize::Zeroizing::new(cesr::encode("A", text.as_bytes())?);
        let seal = |key: &str| -> Result<String> {
            let mut once = zeroize::Zeroizing::new([0u8; 32]);
            keep::entropy(&mut once[..])?;
            cipher::encrypt_secret(&cipher::public_from_signing_key(key)?, &seed, &once)
        };
        let own = seal(witness)?;
        let totp = seal(first)?;
        let totps = match keys.len() {
            1 => Vec::new(),
            _ => keys.iter().map(|key| seal(key)).collect::<Result<_>>()?,
        };
        self.sealed.insert(pre.to_string(), own);
        Ok(Issued { totp, totps })
    }

    /// Whether an `Authorization` header holds a valid code for the identifier: `<code>#<date
    /// and time>`, the code being the identifier's password at that time, and the time within
    /// [`AGE`] before and [`AHEAD`] after `now`. `signer` is the witness's, which opens the
    /// secret. An error where it does not: the code is then neither right nor wrong.
    pub fn check(&self, signer: &dyn Sign, pre: &str, header: &str, now: &str) -> Result<bool> {
        let Some(sealed) = self.sealed.get(pre) else {
            return Ok(false);
        };
        let Some((code, at)) = header.trim().split_once('#') else {
            return Ok(false);
        };
        let (Ok(at), Ok(now)) = (cesr::instant(at), cesr::instant(now)) else {
            return Ok(false);
        };
        let age = (now - at) / 1_000_000;
        if age > AGE || -age > AHEAD {
            return Ok(false);
        }
        let seed = signer
            .decrypt(sealed)
            .map_err(|e| crate::Error(format!("the witness's key did not open the secret: {e}")))?;
        let raw = crate::wipe::ascii(&seed)
            .and_then(|seed| cesr::decode_as("A", &seed).ok())
            .map(zeroize::Zeroizing::new);
        let key = raw
            .and_then(|raw| crate::wipe::ascii(&raw))
            .and_then(|text| base32_decode(&text).ok())
            .map(zeroize::Zeroizing::new);
        let Some(key) = key else {
            return Ok(false);
        };
        let step = (at / 1_000_000).div_euclid(STEP);
        Ok(u64::try_from(step).is_ok_and(|step| {
            // How long the code is, is known to whoever sent it. Where it differs is not.
            password(&key, step)
                .as_bytes()
                .ct_eq(code.trim().as_bytes())
                .into()
        }))
    }
}

/// The RFC 4226 password of `key` at counter `step`: six digits from HMAC-SHA-1, as RFC 6238
/// takes it at each step of [`STEP`] seconds since 1970. Its time does not depend on the password.
pub fn password(key: &[u8], step: u64) -> String {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    // The last four bits say where in the hash the number is: every place is read, and one kept.
    let place = hash[19] & 0x0f;
    let mut bin = 0u32;
    for at in 0..16u8 {
        let i = usize::from(at);
        let here = u32::from_be_bytes([hash[i] & 0x7f, hash[i + 1], hash[i + 2], hash[i + 3]]);
        bin.conditional_assign(&here, at.ct_eq(&place));
    }
    // Each digit is worked out, a leading zero as any other. The divisors are constants, so the
    // compiler makes multiplications of the divisions.
    let digit = |n: u32| char::from(b'0' + (n % 10) as u8);
    [
        digit(bin / 100_000),
        digit(bin / 10_000),
        digit(bin / 1_000),
        digit(bin / 100),
        digit(bin / 10),
        digit(bin),
    ]
    .iter()
    .collect()
}

/// The `Authorization` header a controller sends with an event at `now`: the code of `secret`
/// (as the controller registered it at the witness: 32 characters of base32) at that time, then
/// `#` and the time. A witness takes it for [`AGE`] seconds. This is the controller's side, for a
/// tool with no store, such as the recovery page.
pub fn authorization(secret: &str, now: &str) -> Result<String> {
    let key = zeroize::Zeroizing::new(base32_decode(secret.trim())?);
    let at = crate::cesr::instant(now)?;
    let Ok(step) = u64::try_from((at / 1_000_000).div_euclid(STEP)) else {
        return err(format!("'{now}' is before 1970"));
    };
    Ok(format!("{}#{now}", password(&key, step)))
}

/// -1 where `v` is above `n`, 0 where it is not.
fn above(v: i16, n: i16) -> i16 {
    (n - v) >> 15
}

/// The character of the low five bits of `n`, by arithmetic: a table would be read at a place
/// that a secret picks.
fn character(n: u32) -> u8 {
    let v = (n & 31) as i16;
    // From `A` on; then the step to `2`.
    (v + 0x41 - (above(v, 25) & 41)) as u8
}

/// The value of a character of base32 in either case, or -1, with no branch and no table.
fn quintet(c: u8) -> i16 {
    let c = i16::from(c);
    // Each is one more than the value, so that no match leaves -1.
    let between =
        |low: i16, high: i16, offset: i16| above(c, low - 1) & !above(c, high) & (c + offset);
    between(0x41, 0x5a, 1 - 0x41) + between(0x61, 0x7a, 1 - 0x61) + between(0x32, 0x37, 27 - 0x32)
        - 1
}

/// Bytes written in base32 (RFC 4648), without padding. Its time depends on their length alone.
pub fn base32_encode(bytes: &[u8]) -> String {
    // Room for all of it, so that no part of a secret is left where the text was before.
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            // The character is ASCII, so the mask changes nothing. With it the compiler knows so
            // here, and `push` writes one byte without a look at how many the character takes:
            // neither a branch nor the length of the text follows what is written.
            out.push((character(buffer >> bits) & 0x7f) as char);
        }
    }
    if bits > 0 {
        out.push((character(buffer << (5 - bits)) & 0x7f) as char);
    }
    out
}

/// The bytes of base32 text (RFC 4648), upper or lower case, with or without padding. Its time
/// depends on the length of the text alone.
pub fn base32_decode(text: &str) -> Result<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    // Negative once a character is not base32.
    let mut foreign = 0i16;
    for c in text.trim_end_matches('=').bytes() {
        let value = quintet(c);
        foreign |= value;
        buffer = (buffer << 5) | (value & 31) as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if foreign < 0 {
        return err("the text holds a character that is not base32");
    }
    Ok(std::mem::take(&mut *out))
}

impl Persist for Codes {
    /// Each admitted identifier is one record, with the date and time it was admitted; each
    /// secret one record, sealed to the witness's key.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let records = |map: &BTreeMap<String, String>| {
            map.iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect()
        };
        let mut changes = saved.diff(ADMITTED, records(&self.admitted));
        changes.extend(saved.diff(SECRETS, records(&self.sealed)));
        changes.extend(saved.diff(APPLIED, records(&self.applied)));
        Ok(changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238's test key for SHA-1, and its passwords at the times of its table, cut to six
    /// digits.
    #[test]
    fn a_controller_writes_the_header_a_witness_checks() {
        // RFC 6238's SHA-1 key in base32, at 59 seconds past 1970.
        let secret = base32_encode(b"12345678901234567890");
        let now = "1970-01-01T00:00:59.000000+00:00";
        assert_eq!(
            authorization(&secret, now).unwrap(),
            format!("287082#{now}")
        );
        assert!(authorization("not base32!", now).is_err());
        assert!(authorization(&secret, "yesterday").is_err());
    }

    #[test]
    fn passwords_match_rfc_6238() {
        let key = b"12345678901234567890";
        for (time, eight) in [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
        ] {
            assert_eq!(password(key, time / 30), eight[2..]);
        }
    }

    /// The arithmetic gives what the table says, for every byte there is.
    #[test]
    fn a_character_has_the_value_the_alphabet_gives_it() {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        for c in 0..=255u8 {
            let place = ALPHABET.iter().position(|&a| a == c.to_ascii_uppercase());
            assert_eq!(quintet(c), place.map_or(-1, |i| i as i16), "{c:#x}");
        }
        for (value, &c) in ALPHABET.iter().enumerate() {
            assert_eq!(character(value as u32), c);
            assert_eq!(character(value as u32 | 0xffff_ffe0), c);
        }
    }

    /// Passwords by the plain reading of RFC 4226, for every place the number can have and
    /// with zeros in front.
    #[test]
    fn a_password_is_the_one_rfc_4226_gives() {
        let (mut places, mut short) = (std::collections::BTreeSet::new(), 0);
        for step in 0..2_000u64 {
            let key = [step as u8; 20];
            let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(&step.to_be_bytes());
            let hash = mac.finalize().into_bytes();
            let at = usize::from(hash[19] & 0x0f);
            let number = u32::from_be_bytes(hash[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
            assert_eq!(password(&key, step), format!("{:06}", number % 1_000_000));
            places.insert(at);
            short += usize::from(number % 1_000_000 < 100_000);
        }
        assert!(places.len() == 16 && short > 0);
    }

    #[test]
    fn base32_goes_both_ways() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
        assert!(base32_decode("MZ1").is_err());
        assert_eq!(base32_encode(&[0u8; 20]).len(), 32);
    }

    use crate::keys::Signer;

    fn signer(byte: u8, transferable: bool) -> Signer {
        Signer::from_seed(&[byte; 32], transferable)
    }

    #[test]
    fn a_code_counts_for_its_identifier_within_its_time() {
        let witness = signer(1, false);
        let controller = signer(2, true);
        let pre = "EControllerXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
        let mut codes = Codes::default();
        let keys = vec![controller.public_key()];
        assert!(codes
            .issue(&witness.public_key(), pre, &keys, None)
            .is_err());

        codes.admit(pre, "2026-12-13T00:00:00.000000+00:00");
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        let issued = codes
            .issue(&witness.public_key(), pre, &keys, Some(secret))
            .unwrap();
        assert!(issued.totps.is_empty());
        // The controller opens what it was sent and finds the secret.
        let opened = controller.decrypt(&issued.totp).unwrap();
        let text = cesr::decode_as("A", std::str::from_utf8(&opened).unwrap()).unwrap();
        assert_eq!(text, secret.as_bytes());

        let key = base32_decode(secret).unwrap();
        let at = "2026-12-13T01:00:10.000000+00:00";
        let step = (cesr::instant(at).unwrap() / 1_000_000 / 30) as u64;
        let header = format!("{}#{at}", password(&key, step));
        let now = |iso: &str| iso.to_string();
        assert!(codes
            .check(
                &witness,
                pre,
                &header,
                &now("2026-12-13T01:00:20.000000+00:00")
            )
            .unwrap());
        assert!(codes
            .check(
                &witness,
                pre,
                &header,
                &now("2026-12-13T01:09:59.000000+00:00")
            )
            .unwrap());
        // Too old, too far ahead, another identifier, a wrong code, no time.
        assert!(!codes
            .check(
                &witness,
                pre,
                &header,
                &now("2026-12-13T01:10:20.000000+00:00")
            )
            .unwrap());
        assert!(!codes
            .check(
                &witness,
                pre,
                &header,
                &now("2026-12-13T00:58:00.000000+00:00")
            )
            .unwrap());
        assert!(!codes
            .check(
                &witness,
                "EOther",
                &header,
                &now("2026-12-13T01:00:20.000000+00:00")
            )
            .unwrap());
        let wrong = format!(
            "{:06}#{at}",
            (password(&key, step).parse::<u32>().unwrap() + 1) % 1_000_000
        );
        assert!(!codes
            .check(
                &witness,
                pre,
                &wrong,
                &now("2026-12-13T01:00:20.000000+00:00")
            )
            .unwrap());
        assert!(!codes
            .check(&witness, pre, &password(&key, step), &now(at))
            .unwrap());

        assert!(codes.withdraw(pre));
        assert!(!codes
            .check(
                &witness,
                pre,
                &header,
                &now("2026-12-13T01:00:20.000000+00:00")
            )
            .unwrap());
    }

    #[test]
    fn a_secret_is_sealed_to_each_key_of_several() {
        let witness = signer(1, false);
        let (a, b) = (signer(3, true), signer(4, true));
        let mut codes = Codes::default();
        codes.admit("EGroup", "2026-12-13T00:00:00.000000+00:00");
        let issued = codes
            .issue(
                &witness.public_key(),
                "EGroup",
                &[a.public_key(), b.public_key()],
                None,
            )
            .unwrap();
        assert_eq!(issued.totps.len(), 2);
        let open = |s: &Signer, c: &str| s.decrypt(c).unwrap().to_vec();
        assert_eq!(open(&a, &issued.totp), open(&b, &issued.totps[1]));
    }
}
