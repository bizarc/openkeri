//! CESR codes: a primitive is a code followed by its bytes, sized so every
//! primitive is a whole number of four-character groups in text and of
//! three-byte groups in binary. The code says how long the primitive is, so
//! one is lifted off a stream with no delimiter.
//!
//! This module holds the size of every code in the KERI/ACDC tables, and
//! reads and writes any of them in both domains as a code and raw bytes,
//! whether or not the crate can compute with the algorithm the code names:
//!
//! - [`Primitive`]: the primitive codes of the specification's master table
//!   (fixed sizes, tags and other values carried in the code itself, and the
//!   variable sizes).
//! - [`Indexed`]: the indexed signature codes, read only where a group calls
//!   for them. [`IndexedSignature`] is the Ed25519 one the logs use.
//! - [`Counter`]: small and large count codes and the genus and version
//!   code, with the two count code tables of the KERI/ACDC genus
//!   ([`Table`]).
//!
//! Text and binary convert as a whole: the binary form of any run of
//! primitives and groups is the Base64 decoding of its text ([`to_binary`],
//! [`to_text`]).

use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{err, Result};
use crate::keys::Algorithm;

pub const SEED: &str = "A";
pub const KEY_NON_TRANSFERABLE: &str = "B";
pub const KEY: &str = "D";
pub const DIGEST: &str = "E";
pub const NUMBER: &str = "0A";
pub const SIGNATURE: &str = "0B";

/// -1 where `v` is above `n`, 0 where it is not. Both are between -256 and 256.
fn above(v: i16, n: i16) -> i16 {
    (n - v) >> 15
}

/// The value of a character of the alphabet, or -1. It is worked out by arithmetic, with no
/// branch and no table, so its time does not depend on the character: text that is read may be a
/// seed or a salt.
fn sextet(c: u8) -> i16 {
    let c = i16::from(c);
    // `offset` added to the character where it is between `low` and `high`, and 0 where not.
    let between =
        |low: i16, high: i16, offset: i16| above(c, low - 1) & !above(c, high) & (c + offset);
    // Each is one more than the value, so that no match leaves -1.
    between(0x41, 0x5a, 1 - 0x41)
        + between(0x61, 0x7a, 27 - 0x61)
        + between(0x30, 0x39, 53 - 0x30)
        + between(0x2d, 0x2d, 63 - 0x2d)
        + between(0x5f, 0x5f, 64 - 0x5f)
        - 1
}

/// The character of the low six bits of `n`, by arithmetic, as [`sextet`] reads it: what is
/// written may be a secret, and a table would be read at a place the secret picks.
fn character(n: u32) -> u8 {
    let v = (n & 63) as i16;
    // From `A` on; then the steps to `a`, `0`, `-` and `_`.
    let c = v + 0x41 + (above(v, 25) & 6) - (above(v, 51) & 75) - (above(v, 61) & 13)
        + (above(v, 62) & 49);
    c as u8
}

fn value_of(c: u8) -> Result<u32> {
    match sextet(c) {
        -1 => err(format!(
            "'{}' is not a Base64 URL-safe character",
            c as char
        )),
        v => Ok(v as u32),
    }
}

/// URL-safe Base64 without padding. Its time depends on the length of `bytes` alone.
pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            // The character is ASCII, so the mask changes nothing. With it the compiler knows so
            // here, and `push` writes one byte without a look at how many the character takes:
            // neither a branch nor the length of the text follows what is written.
            out.push((character(n >> (18 - 6 * i)) & 0x7f) as char);
        }
    }
    out
}

/// The time depends on the length of the text alone, unless the text is refused: then it is read
/// again, to name the first character that is wrong.
fn b64_decode_ascii(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() % 4 == 1 {
        return err("Base64 text of this length encodes no whole number of bytes");
    }
    // What is decoded may be a secret: it is wiped where the text is refused.
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 3 / 4));
    // Negative once a character is not of the alphabet, and not zero once an unused bit is set.
    let (mut foreign, mut unused) = (0i16, 0u32);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let value = sextet(c);
            foreign |= value;
            n |= ((value & 63) as u32) << (18 - 6 * i);
        }
        let whole = chunk.len() - 1;
        for i in 0..whole {
            out.push((n >> (16 - 8 * i)) as u8);
        }
        unused |= n & ((1 << (8 * (3 - whole))) - 1);
    }
    if foreign < 0 {
        for &c in bytes {
            value_of(c)?;
        }
    }
    if unused != 0 {
        return err("Base64 text has non-zero unused bits");
    }
    Ok(std::mem::take(&mut *out))
}

/// The bytes of URL-safe Base64 text without padding. Unused trailing bits must be zero.
pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    b64_decode_ascii(text.as_bytes())
}

/// A non-negative integer as `length` Base64 characters, most significant first.
pub fn int_to_b64(mut n: u64, length: usize) -> Result<String> {
    let mut chars = vec![b'A'; length];
    for slot in chars.iter_mut().rev() {
        *slot = character((n & 63) as u32);
        n >>= 6;
    }
    if n != 0 {
        return err("the number does not fit its Base64 field");
    }
    Ok(String::from_utf8(chars).expect("alphabet is ASCII"))
}

fn ascii_to_int(text: &[u8]) -> Result<u64> {
    let mut n = 0u64;
    for &c in text {
        n = n << 6 | value_of(c)? as u64;
    }
    Ok(n)
}

pub fn b64_to_int(text: &str) -> Result<u64> {
    ascii_to_int(text.as_bytes())
}

fn ascii(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The first `chars` Base64 characters of binary `bytes`.
fn head(bytes: &[u8], chars: usize) -> Result<String> {
    let need = (chars * 6).div_ceil(8);
    let Some(front) = bytes.get(..need) else {
        return err("the bytes end inside a code");
    };
    Ok(b64_encode(front)[..chars].to_string())
}

/// The binary form of text that is a whole number of four-character groups.
pub fn to_binary(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return err("text is converted to binary in whole groups of four characters");
    }
    b64_decode(text)
}

/// The text form of binary that is a whole number of three-byte groups.
pub fn to_text(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(3) {
        return err("binary is converted to text in whole groups of three bytes");
    }
    Ok(b64_encode(bytes))
}

/// The sizes of a primitive code, in characters of text: the stable part of the code (`hard`), the
/// part that varies (`soft`: a size, or a value carried in the code), how many of the soft
/// characters are filler (`extra`), the whole primitive (`full`, absent when the soft part gives
/// the size), and the zero bytes put in front of the raw value (`lead`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    pub hard: usize,
    pub soft: usize,
    pub extra: usize,
    pub full: Option<usize>,
    pub lead: usize,
}

/// How many characters the stable part of a primitive code takes, from its first character.
fn hard_size(first: u8) -> Result<usize> {
    match first {
        b'A'..=b'Z' | b'a'..=b'z' => Ok(1),
        b'0' | b'4' | b'5' | b'6' => Ok(2),
        b'1' | b'2' | b'3' | b'7' | b'8' | b'9' => Ok(4),
        b'-' => err("the text starts with a count code where a primitive is expected"),
        b'_' => err("the text starts with an op code, and none is defined"),
        _ => err("the text does not start with a primitive code"),
    }
}

/// The sizes of a primitive code of the KERI/ACDC table, version 2.00.
pub fn sizes(code: &str) -> Result<Sizes> {
    let fixed = |hard, soft, extra, full, lead| {
        Ok(Sizes {
            hard,
            soft,
            extra,
            full: Some(full),
            lead,
        })
    };
    let plain = |full| fixed(code.len(), 0, 0, full, 0);
    match code {
        "A" | "B" | "C" | "D" | "E" | "F" | "G" | "H" | "I" | "J" | "O" | "Q" | "a" => plain(44),
        "K" | "L" => plain(76),
        "M" => plain(4),
        "N" => plain(12),
        "P" => plain(124),
        "R" => plain(8),
        "S" => plain(16),
        "T" => plain(20),
        "U" => plain(24),
        "V" => fixed(1, 0, 0, 4, 1),
        "W" => plain(4),
        "X" => fixed(1, 3, 0, 4, 0),
        "Y" => fixed(1, 7, 0, 8, 0),
        "Z" => fixed(1, 11, 0, 12, 0),
        "0A" => plain(24),
        "0B" | "0C" | "0D" | "0E" | "0F" | "0G" | "0I" => plain(88),
        "0H" => plain(8),
        "0J" => fixed(2, 2, 1, 4, 0),
        "0K" => fixed(2, 2, 0, 4, 0),
        "0L" => fixed(2, 6, 1, 8, 0),
        "0M" => fixed(2, 6, 0, 8, 0),
        "0N" => fixed(2, 10, 1, 12, 0),
        "0O" => fixed(2, 10, 0, 12, 0),
        "0P" => fixed(2, 22, 0, 32, 0),
        "0Q" => fixed(2, 22, 0, 28, 0),
        "0R" => fixed(2, 22, 0, 76, 0),
        "0S" => fixed(2, 22, 0, 72, 0),
        "1AAA" | "1AAB" | "1AAI" | "1AAJ" => plain(48),
        "1AAC" | "1AAD" => plain(80),
        "1AAE" => plain(156),
        "1AAF" => fixed(4, 4, 0, 8, 0),
        "1AAG" => plain(36),
        "1AAH" => plain(100),
        "1AAK" | "1AAL" | "1AAM" | "1AAO" | "1AAP" => plain(4),
        "1AAN" => fixed(4, 8, 0, 12, 0),
        // The experiment's codes, as keripy's development branch has them: the ML-DSA-65
        // signature, seed and keys. The specification's table has none of them.
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        "1AAV" => plain(4416),
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        "2AAC" => fixed(4, 0, 0, 48, 1),
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        "2AAD" | "2AAE" => fixed(4, 0, 0, 2608, 1),
        _ => {
            let b = code.as_bytes();
            let kind = |c: u8| matches!(c, b'A'..=b'F' | b'H');
            let (soft, lead) = match b {
                [s @ b'4'..=b'6', k] if kind(*k) => (2, s - b'4'),
                [s @ b'7'..=b'9', b'A', b'A', k] if kind(*k) => (4, s - b'7'),
                _ => return err(format!("'{code}' is not a primitive code of the table")),
            };
            Ok(Sizes {
                hard: b.len(),
                soft,
                extra: 0,
                full: None,
                lead: lead as usize,
            })
        }
    }
}

/// The full size in characters of a primitive with this fixed-size code.
pub fn full_size(code: &str) -> Result<usize> {
    sizes(code)?.full.ok_or_else(|| {
        crate::Error(format!(
            "a '{code}' primitive has no fixed size; its code carries the size"
        ))
    })
}

/// A primitive of any code in the table: the code, the value the code itself carries where it
/// carries one (a tag, the head of a datagram), and the raw bytes.
///
/// Its bytes are not wiped when it is dropped, since most primitives are public. [`encode`] and
/// [`decode_as`] leave no copy of theirs, and give a secret to a caller who wipes it.
#[derive(Clone)]
pub struct Primitive {
    pub code: String,
    pub soft: String,
    pub raw: Vec<u8>,
}

/// The raw bytes, which may be a secret, are compared in a time that depends on their length alone.
impl PartialEq for Primitive {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code && self.soft == other.soft && bool::from(self.raw.ct_eq(&other.raw))
    }
}

impl Eq for Primitive {}

/// The codes of private material: the seeds of each algorithm, a salt (`0A` is any 128-bit
/// number, a sequence number too), and an X25519 private key.
const PRIVATE_CODES: [&str; 6] = ["A", "J", "Q", "K", "0A", "O"];

/// The bytes are not shown where the code is one of private material.
impl fmt::Debug for Primitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct("Primitive");
        shown.field("code", &self.code).field("soft", &self.soft);
        match PRIVATE_CODES.contains(&self.code.as_str()) {
            true => shown.field("raw", &format_args!("..")),
            false => shown.field("raw", &self.raw),
        };
        shown.finish()
    }
}

/// `raw` behind `zeros` bytes of zeros, in Base64. It is wiped when dropped, as the padded
/// bytes are, since `raw` may be a secret.
fn padded_text(zeros: usize, raw: &[u8]) -> Zeroizing<String> {
    let mut padded = Zeroizing::new(Vec::with_capacity(zeros + raw.len()));
    padded.resize(zeros, 0u8);
    padded.extend_from_slice(raw);
    Zeroizing::new(b64_encode(&padded))
}

impl Primitive {
    pub fn new(code: &str, raw: &[u8]) -> Self {
        Self {
            code: code.into(),
            soft: String::new(),
            raw: raw.to_vec(),
        }
    }

    /// A primitive of a variable-size family (`A` Base64 text, `B` bytes, `C` to `F` ciphers, `H`
    /// decimal text): the code is chosen by the size of `raw`.
    pub fn variable(family: char, raw: &[u8]) -> Result<Self> {
        let lead = (3 - raw.len() % 3) % 3;
        let small = (raw.len() + lead) / 3 < 4096;
        let code = if small {
            format!("{}{family}", lead + 4)
        } else {
            format!("{}AA{family}", lead + 7)
        };
        sizes(&code)?;
        Ok(Self::new(&code, raw))
    }

    /// A tag: one to eleven Base64 characters carried in the code, with no raw bytes.
    pub fn tag(text: &str) -> Result<Self> {
        let code = match text.len() {
            1 => "0J",
            2 => "0K",
            3 => "X",
            4 => "1AAF",
            5 => "0L",
            6 => "0M",
            7 => "Y",
            8 => "1AAN",
            9 => "0N",
            10 => "0O",
            11 => "Z",
            _ => return err("a tag is one to eleven characters"),
        };
        for &c in text.as_bytes() {
            value_of(c)?;
        }
        Ok(Self {
            code: code.into(),
            soft: text.into(),
            raw: vec![],
        })
    }

    /// Text made only of Base64 characters, as a primitive of the `A` family. This is how a SAD
    /// path is written. Text that starts with `A` does not always read back the same.
    pub fn base64_text(text: &str) -> Result<Self> {
        let over = text.len() % 4;
        let filled = format!("{}{text}", "A".repeat((4 - over) % 4));
        let lead = (3 - over) % 3;
        Self::variable('A', &b64_decode(&filled)?[lead..])
    }

    /// The text of a primitive of the `A` family.
    pub fn as_base64_text(&self) -> Result<String> {
        let z = sizes(&self.code)?;
        if z.full.is_some() || !self.code.ends_with('A') {
            return err(format!("a '{}' primitive is not Base64 text", self.code));
        }
        let mut padded = vec![0u8; z.lead];
        padded.extend_from_slice(&self.raw);
        let text = b64_encode(&padded);
        let filler = match z.lead {
            0 if text.starts_with('A') => 1,
            0 => 0,
            lead => lead + 1,
        };
        Ok(text[filler..].to_string())
    }

    /// The primitive in the text domain.
    pub fn text(&self) -> Result<String> {
        let code = &self.code;
        let z = sizes(code)?;
        let raw = &self.raw;
        let Some(full) = z.full else {
            if !self.soft.is_empty() {
                return err(format!(
                    "a '{code}' primitive carries its size, not a value"
                ));
            }
            if z.lead != (3 - raw.len() % 3) % 3 {
                return err(format!(
                    "the code '{code}' does not fit {} bytes",
                    raw.len()
                ));
            }
            let groups = ((raw.len() + z.lead) / 3) as u64;
            let Ok(size) = int_to_b64(groups, z.soft) else {
                return err(format!(
                    "{} bytes are too many for the code '{code}'",
                    raw.len()
                ));
            };
            let body = padded_text(z.lead, raw);
            return Ok([code, size.as_str(), &body].concat());
        };
        if self.soft.len() != z.soft - z.extra {
            return err(format!(
                "the code '{code}' carries {} characters of its own, not {}",
                z.soft - z.extra,
                self.soft.len()
            ));
        }
        for &c in self.soft.as_bytes() {
            value_of(c)?;
        }
        let code_size = z.hard + z.soft;
        let pad = code_size % 4;
        let takes = (full - code_size + pad) / 4 * 3 - pad - z.lead;
        if raw.len() != takes {
            return err(format!(
                "the code '{code}' takes {takes} bytes, not {}",
                raw.len()
            ));
        }
        let body = padded_text(pad + z.lead, raw);
        Ok([code, "_".repeat(z.extra).as_str(), &self.soft, &body[pad..]].concat())
    }

    /// The primitive in the binary domain.
    pub fn binary(&self) -> Result<Vec<u8>> {
        b64_decode(&Zeroizing::new(self.text()?))
    }

    pub(crate) fn parse_ascii(text: &[u8]) -> Result<(Self, usize)> {
        let short = || crate::Error("the text ends inside a primitive".into());
        let hard = hard_size(*text.first().ok_or_else(short)?)?;
        let code = ascii(text.get(..hard).ok_or_else(short)?);
        let z = sizes(&code)?;
        let code_size = z.hard + z.soft;
        let soft = text.get(hard..code_size).ok_or_else(short)?;
        let (full, soft) = match z.full {
            Some(full) => {
                if soft[..z.extra].iter().any(|&c| c != b'_') {
                    return err(format!(
                        "the filler of a '{code}' primitive is not '_' characters"
                    ));
                }
                for &c in &soft[z.extra..] {
                    value_of(c)?;
                }
                (full, ascii(&soft[z.extra..]))
            }
            None => (code_size + ascii_to_int(soft)? as usize * 4, String::new()),
        };
        let body = text.get(code_size..full).ok_or_else(|| {
            crate::Error(format!(
                "a '{code}' primitive is {full} characters, and the text ends before that"
            ))
        })?;
        let pad = code_size % 4;
        let mut filled = Zeroizing::new(Vec::with_capacity(pad + body.len()));
        filled.resize(pad, b'A');
        filled.extend_from_slice(body);
        let padded = Zeroizing::new(b64_decode_ascii(&filled)?);
        let Some(lead) = padded.get(..pad + z.lead) else {
            return err(format!(
                "a '{code}' primitive of {full} characters is too short to hold its {} lead bytes",
                z.lead
            ));
        };
        if lead.iter().any(|&b| b != 0) {
            return err("the primitive has non-zero padding bits");
        }
        Ok((
            Self {
                code,
                soft,
                raw: padded[pad + z.lead..].to_vec(),
            },
            full,
        ))
    }

    /// The primitive at the head of `text`, and the characters it took.
    pub fn parse_text(text: &str) -> Result<(Self, usize)> {
        Self::parse_ascii(text.as_bytes())
    }

    /// The primitive at the head of binary `bytes`, and the bytes it took.
    pub fn parse_binary(bytes: &[u8]) -> Result<(Self, usize)> {
        let first = head(bytes, 1)?;
        let hard = hard_size(first.as_bytes()[0])?;
        let z = sizes(&head(bytes, hard)?)?;
        let code_size = z.hard + z.soft;
        let full = match z.full {
            Some(full) => full,
            None => code_size + b64_to_int(&head(bytes, code_size)?[hard..])? as usize * 4,
        };
        let Some(whole) = bytes.get(..full / 4 * 3) else {
            return err("the bytes end inside a primitive");
        };
        let (primitive, _) = Self::parse_text(&Zeroizing::new(b64_encode(whole)))?;
        Ok((primitive, whole.len()))
    }
}

/// A primitive: `code` then `raw`, for a code that carries no value of its own.
pub fn encode(code: &str, raw: &[u8]) -> Result<String> {
    let mut primitive = Primitive::new(code, raw);
    let text = primitive.text();
    primitive.raw.zeroize();
    text
}

/// The code and bytes of a primitive that is the whole of `text`.
pub fn decode(text: &str) -> Result<(&str, Vec<u8>)> {
    let (mut primitive, used) = Primitive::parse_text(text)?;
    if used != text.len() {
        primitive.raw.zeroize();
        return err(format!(
            "a '{}' primitive is {used} characters, not {}",
            primitive.code,
            text.len()
        ));
    }
    Ok((&text[..primitive.code.len()], primitive.raw))
}

/// The bytes of a primitive that must carry `code`.
pub fn decode_as(code: &str, text: &str) -> Result<Vec<u8>> {
    let (found, mut raw) = decode(text)?;
    if found != code {
        raw.zeroize();
        return err(format!("expected a '{code}' primitive, found '{found}'"));
    }
    Ok(raw)
}

/// The Blake3-256 digest of `bytes`, as an `E` primitive.
pub fn digest(bytes: &[u8]) -> String {
    encode(DIGEST, blake3::hash(bytes).as_bytes()).expect("32 bytes fit the digest code")
}

/// A sequence number as a `0A` primitive: sixteen bytes, big-endian.
pub fn number(n: u128) -> String {
    encode(NUMBER, &n.to_be_bytes()).expect("16 bytes fit the number code")
}

pub fn number_of(text: &str) -> Result<u128> {
    let raw = decode_as(NUMBER, text)?;
    Ok(u128::from_be_bytes(raw.try_into().expect("16 bytes")))
}

/// A date and time as a `1AAG` primitive: ISO 8601 with microseconds and an offset, for example
/// `2026-12-06T10:00:00.000000+00:00`, with `:` written `c`, `.` written `d` and `+` written `p`.
pub fn datetime(iso: &str) -> Result<String> {
    let well_formed = iso.len() == 32
        && iso.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 | 29 => b == b':',
            19 => b == b'.',
            26 => b == b'+' || b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !well_formed {
        return err(format!(
            "'{iso}' is not a date and time with microseconds and an offset"
        ));
    }
    Ok(format!(
        "1AAG{}",
        iso.replace(':', "c").replace('.', "d").replace('+', "p")
    ))
}

/// The instant a date and time names, in microseconds since 1970 in UTC, so that two of them with
/// different offsets compare.
pub fn instant(iso: &str) -> Result<i128> {
    datetime(iso)?;
    let n = |range: std::ops::Range<usize>| -> i128 { iso[range].parse().unwrap_or(0) };
    let (year, month, day) = (n(0..4), n(5..7), n(8..10));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || n(11..13) > 23 || n(14..16) > 59 {
        return err(format!("'{iso}' is not a date and time"));
    }
    // Days since 1970-01-01 of a date in the Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    let seconds = days * 86_400 + n(11..13) * 3_600 + n(14..16) * 60 + n(17..19);
    let offset = (n(27..29) * 3_600 + n(30..32) * 60) * if &iso[26..27] == "-" { -1 } else { 1 };
    Ok((seconds - offset) * 1_000_000 + n(20..26))
}

/// The date and time a `1AAG` primitive holds.
pub fn datetime_of(text: &str) -> Result<String> {
    match text.strip_prefix("1AAG") {
        Some(body) if body.len() == 32 => {
            let iso = body.replace('c', ":").replace('d', ".").replace('p', "+");
            datetime(&iso).map(|_| iso)
        }
        _ => err("expected a date and time under the code '1AAG'"),
    }
}

/// The sizes of an indexed signature code: the code, the characters of index and other index after
/// it, how many of those are the other index, and the whole.
fn indexed_sizes(code: &str) -> Result<(usize, usize, usize)> {
    match code {
        // `E` and `F` (ECDSA secp256r1) are keripy's; the specification's table does not list them.
        "A" | "B" | "C" | "D" | "E" | "F" => Ok((1, 0, 88)),
        "0A" | "0B" => Ok((2, 1, 156)),
        "2A" | "2B" | "2C" | "2D" | "2E" | "2F" => Ok((4, 2, 92)),
        "3A" | "3B" => Ok((6, 3, 160)),
        // The experiment's codes for ML-DSA-65, as keripy's development branch has them.
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        "0G" | "0H" => Ok((2, 1, 4416)),
        #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
        "3G" | "3H" => Ok((6, 3, 4420)),
        _ => err(format!("'{code}' is not an indexed signature code")),
    }
}

/// Whether an indexed code says the key is in the current list only.
fn current_only(code: &str) -> bool {
    matches!(code, "B" | "D" | "F" | "0B" | "2B" | "2D" | "2F" | "3B")
        || (cfg!(all(openkeri_unstable, feature = "ml-dsa")) && matches!(code, "0H" | "3H"))
}

/// An indexed signature of any algorithm in the table: its code, the index of its key in the
/// current key list, the index of that key's digest in the prior next-key list (absent when the
/// code says current only), and the signature bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indexed {
    pub code: String,
    pub index: u32,
    pub ondex: Option<u32>,
    pub raw: Vec<u8>,
}

impl Indexed {
    pub fn text(&self) -> Result<String> {
        let code = &self.code;
        let (soft, other, full) = indexed_sizes(code)?;
        let code_size = code.len() + soft;
        let pad = code_size % 4;
        let takes = (full - code_size + pad) / 4 * 3 - pad;
        if self.raw.len() != takes {
            return err(format!(
                "a signature under the code '{code}' is {takes} bytes, not {}",
                self.raw.len()
            ));
        }
        let ondex = match (current_only(code), other, self.ondex) {
            (true, _, None) => 0,
            (true, _, Some(_)) => return err(format!("the code '{code}' carries no other index")),
            (false, 0, Some(o)) if o == self.index => 0,
            (false, 0, _) => {
                return err(format!("the code '{code}' says both indices are the same"))
            }
            (false, _, Some(o)) => o,
            (false, _, None) => return err(format!("the code '{code}' needs the other index")),
        };
        let fits = |n: u32, chars: usize| {
            int_to_b64(n as u64, chars)
                .or_else(|_| err(format!("the index {n} does not fit the code '{code}'")))
        };
        let mut padded = vec![0u8; pad];
        padded.extend_from_slice(&self.raw);
        Ok(format!(
            "{code}{}{}{}",
            fits(self.index, soft - other)?,
            fits(ondex, other)?,
            &b64_encode(&padded)[pad..]
        ))
    }

    pub fn binary(&self) -> Result<Vec<u8>> {
        b64_decode(&self.text()?)
    }

    pub(crate) fn parse_ascii(text: &[u8]) -> Result<(Self, usize)> {
        let short = || crate::Error("the text ends inside an indexed signature".into());
        let hard = match text.first() {
            Some(b'A'..=b'Z' | b'a'..=b'z') => 1,
            Some(b'0'..=b'9') => 2,
            _ => return err("the text does not start with an indexed signature code"),
        };
        let code = ascii(text.get(..hard).ok_or_else(short)?);
        let (soft, other, full) = indexed_sizes(&code)?;
        let code_size = hard + soft;
        let whole = text.get(..full).ok_or_else(|| {
            crate::Error(format!(
                "the text ends inside an indexed signature of {full} characters"
            ))
        })?;
        let index = ascii_to_int(&whole[hard..code_size - other])? as u32;
        let stated = ascii_to_int(&whole[code_size - other..code_size])? as u32;
        let ondex = match (current_only(&code), other) {
            (true, _) if stated != 0 => {
                return err(format!(
                    "the code '{code}' carries no other index, and one is given"
                ))
            }
            (true, _) => None,
            (false, 0) => Some(index),
            (false, _) => Some(stated),
        };
        let pad = code_size % 4;
        let mut filled = vec![b'A'; pad];
        filled.extend_from_slice(&whole[code_size..]);
        let padded = b64_decode_ascii(&filled)?;
        if padded[..pad].iter().any(|&b| b != 0) {
            return err("the indexed signature has non-zero padding bits");
        }
        Ok((
            Self {
                code,
                index,
                ondex,
                raw: padded[pad..].to_vec(),
            },
            full,
        ))
    }

    /// The indexed signature at the head of `text`, and the characters it took.
    pub fn parse_text(text: &str) -> Result<(Self, usize)> {
        Self::parse_ascii(text.as_bytes())
    }

    /// The indexed signature at the head of binary `bytes`, and the bytes it took.
    pub fn parse_binary(bytes: &[u8]) -> Result<(Self, usize)> {
        let first = head(bytes, 1)?;
        let hard = if first.as_bytes()[0].is_ascii_alphabetic() {
            1
        } else {
            2
        };
        let (_, _, full) = indexed_sizes(&head(bytes, hard)?)?;
        let Some(whole) = bytes.get(..full / 4 * 3) else {
            return err("the bytes end inside an indexed signature");
        };
        let (indexed, _) = Self::parse_text(&b64_encode(whole))?;
        Ok((indexed, whole.len()))
    }
}

/// A signature with the index of the key that made it. `ondex` is the index of
/// that key's digest in the prior event's next-key list: the same as `index`
/// in the plain form, absent when the key was not committed to there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSignature {
    pub index: u32,
    pub ondex: Option<u32>,
    pub raw: Vec<u8>,
    /// The algorithm of the signature, which picks its code.
    pub algorithm: Algorithm,
}

impl IndexedSignature {
    /// An Ed25519 signature by the key at `index` in both lists.
    pub fn both(index: u32, raw: Vec<u8>) -> Self {
        Self {
            index,
            ondex: Some(index),
            raw,
            algorithm: Algorithm::Ed25519,
        }
    }

    /// The signature in text, under the shortest code of its algorithm that holds its indices.
    pub fn encode(&self) -> Result<String> {
        let [both, current, big_both, big_current] = self.algorithm.indexed_codes();
        // A short code has one index character, or one for each index where it carries both.
        let short = self.index < 64;
        let code = match self.ondex {
            Some(o) if o == self.index && short && both.len() == 1 => both,
            Some(o) if both.len() == 2 && short && o < 64 => both,
            None if short => current,
            Some(_) => big_both,
            None => big_current,
        };
        Indexed {
            code: code.into(),
            index: self.index,
            ondex: self.ondex,
            raw: self.raw.clone(),
        }
        .text()
    }

    /// The signature an indexed signature of any code holds.
    pub fn from_indexed(indexed: Indexed) -> Result<Self> {
        let Some(algorithm) = Algorithm::of_indexed_code(&indexed.code) else {
            return err(format!(
                "'{}' is not an indexed signature code",
                indexed.code
            ));
        };
        Ok(Self {
            index: indexed.index,
            ondex: indexed.ondex,
            raw: indexed.raw,
            algorithm,
        })
    }

    /// The indexed signature at the head of `text`, and the characters it took.
    pub fn parse(text: &str) -> Result<(Self, usize)> {
        let (indexed, used) = Indexed::parse_text(text)?;
        Ok((Self::from_indexed(indexed)?, used))
    }
}

/// A count code table of the KERI/ACDC genus. In version 1.00 most counts are of items (signatures,
/// couples); in version 2.00 every count is of four-character groups, so any group is lifted off
/// whole. Version 1.00 is keripy's table: the specification does not list it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    V1,
    V2,
}

/// What a group holds, as far as framing goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contents {
    /// Indexed signatures.
    Indexed,
    /// Primitives and nested groups, each told by its own code.
    Mixed,
    /// Items of three primitives and then an indexed signature.
    Quadruples,
    /// Carried whole and not read inside.
    Opaque,
}

/// One count code of a table: what it is called, what its count counts, and what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupKind {
    pub name: &'static str,
    /// Whether the count is of four-character groups. Otherwise it is of items.
    pub counts_groups: bool,
    pub contents: Contents,
    /// For a count of items: the primitives in each item.
    pub item: usize,
    /// For a count of items: whether each item ends with a nested group.
    pub nested: bool,
    /// Whether a genus and version code that comes first inside the group changes the table for
    /// the rest of the group.
    pub allows_override: bool,
    /// The minor version of the table that added the code. A stream that states an earlier
    /// minor version does not hold it.
    pub since: u16,
}

impl Table {
    /// The table a genus and version code names.
    pub fn of_version(major: u8) -> Result<Self> {
        match major {
            1 => Ok(Table::V1),
            2 => Ok(Table::V2),
            _ => err(format!(
                "version {major} of the KERI/ACDC code table is not one this crate holds"
            )),
        }
    }

    /// The latest minor version of this table that the crate holds. An added code raises the
    /// minor version, and a change to a code's meaning raises the major version, so a stream
    /// that states a later minor version is read with the codes held here, and may hold codes
    /// that are not.
    pub fn minor(self) -> u16 {
        0
    }

    /// The count code with this letter in the given minor version of the table: nothing where
    /// the table has no such code, or added it in a later minor version.
    pub fn group_at(self, letter: char, minor: u16) -> Option<GroupKind> {
        self.group(letter).filter(|kind| kind.since <= minor)
    }

    /// The count code with this letter, where the table has one.
    pub fn group(self, letter: char) -> Option<GroupKind> {
        use Contents::*;
        let items = |name, contents, item, nested| {
            Some(GroupKind {
                name,
                counts_groups: false,
                contents,
                item,
                nested,
                allows_override: false,
                since: 0,
            })
        };
        let groups = |name, contents, allows_override| {
            Some(GroupKind {
                name,
                counts_groups: true,
                contents,
                item: 0,
                nested: false,
                allows_override,
                since: 0,
            })
        };
        match (self, letter) {
            (Table::V1, 'A') => items("controller indexed signatures", Indexed, 1, false),
            (Table::V1, 'B') => items("witness indexed signatures", Indexed, 1, false),
            (Table::V1, 'C') => items("non-transferable receipt couples", Mixed, 2, false),
            // keripy 1.0.0 had `-D`; its later version 1 table leaves it out.
            (Table::V1, 'D') => items("transferable receipt quadruples", Quadruples, 3, false),
            (Table::V1, 'E') => items("first seen replay couples", Mixed, 2, false),
            (Table::V1, 'F') => items("transferable indexed signature groups", Mixed, 3, true),
            (Table::V1, 'G') => items("seal source couples", Mixed, 2, false),
            (Table::V1, 'H') => items("transferable last indexed signature groups", Mixed, 1, true),
            (Table::V1, 'I') => items("seal source triples", Mixed, 3, false),
            (Table::V1, 'L') => groups("pathed material", Mixed, false),
            (Table::V1, 'T') => groups("generic group", Mixed, true),
            (Table::V1, 'U') => groups("message with attachments", Mixed, true),
            (Table::V1, 'V') => groups("attachments", Mixed, true),
            (Table::V1, 'W') => groups("enclosed non-native message", Mixed, false),
            (Table::V1, 'Z') => groups("ESSR payload", Opaque, false),
            (Table::V2, 'A') => groups("generic pipeline group", Mixed, true),
            (Table::V2, 'B') => groups("message with attachments", Mixed, true),
            (Table::V2, 'C') => groups("attachments", Mixed, true),
            (Table::V2, 'D') => groups("datagram stream segment", Opaque, false),
            (Table::V2, 'E') => groups("ESSR wrapper", Opaque, false),
            (Table::V2, 'F') => groups("native message with fixed fields", Mixed, false),
            (Table::V2, 'G') => groups("native message as a field map", Mixed, false),
            (Table::V2, 'H') => groups("enclosed non-native message", Mixed, false),
            (Table::V2, 'I') => groups("generic field map", Mixed, false),
            (Table::V2, 'J') => groups("generic list", Mixed, false),
            (Table::V2, 'K') => groups("controller indexed signatures", Indexed, false),
            (Table::V2, 'L') => groups("witness indexed signatures", Indexed, false),
            (Table::V2, 'M') => groups("non-transferable receipt couples", Mixed, false),
            (Table::V2, 'N') => groups("transferable receipt quadruples", Quadruples, false),
            (Table::V2, 'O') => groups("first seen replay couples", Mixed, false),
            (Table::V2, 'P') => groups("pathed material", Mixed, false),
            (Table::V2, 'Q') => groups("digest seals", Mixed, false),
            (Table::V2, 'R') => groups("Merkle tree root seals", Mixed, false),
            (Table::V2, 'S') => groups("seal source couples", Mixed, false),
            (Table::V2, 'T') => groups("seal source triples", Mixed, false),
            (Table::V2, 'U') => groups("last event seals", Mixed, false),
            (Table::V2, 'V') => groups("backer registrar seal couples", Mixed, false),
            (Table::V2, 'W') => groups("typed digest seal couples", Mixed, false),
            (Table::V2, 'X') => groups("transferable indexed signature groups", Mixed, false),
            (Table::V2, 'Y') => groups("transferable last indexed signature groups", Mixed, false),
            (Table::V2, 'Z') => groups("ESSR payload", Opaque, false),
            (Table::V2, 'a') => groups("blinded state quadruples", Mixed, false),
            (Table::V2, 'b') => groups("bound blinded state sextuples", Mixed, false),
            (Table::V2, 'c') => groups("typed and blinded media type quadruples", Mixed, false),
            _ => None,
        }
    }
}

/// A count code. `code` is `-` and a letter for a small count (to 4,095), `--` and a letter for a
/// large one (to 1,073,741,823), or `-_` and three characters of genus for the genus and version
/// code, whose `count` is the version: the major version times 4,096 plus the minor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    pub code: String,
    pub count: u64,
}

impl Counter {
    /// The count code with this letter: small when the count fits, large otherwise.
    pub fn new(letter: char, count: u64) -> Result<Self> {
        if !letter.is_ascii_alphabetic() {
            return err(format!("'{letter}' is not the letter of a count code"));
        }
        if count >= 1 << 30 {
            return err("the count does not fit a large count code");
        }
        let dashes = if count < 4096 { "-" } else { "--" };
        Ok(Self {
            code: format!("{dashes}{letter}"),
            count,
        })
    }

    /// The genus and version code of the KERI/ACDC genus (`AAA`).
    pub fn genus_version(major: u8, minor: u16) -> Result<Self> {
        if major >= 64 || minor >= 4096 {
            return err("a table version is a major below 64 and a minor below 4,096");
        }
        Ok(Self {
            code: "-_AAA".into(),
            count: (major as u64) << 12 | minor as u64,
        })
    }

    pub fn is_genus_version(&self) -> bool {
        self.code.starts_with("-_")
    }

    /// The major and minor version a genus and version code states.
    pub fn version(&self) -> (u8, u16) {
        ((self.count >> 12) as u8, (self.count & 4095) as u16)
    }

    /// The letter of a small or large count code.
    pub fn letter(&self) -> char {
        self.code.chars().last().unwrap_or('-')
    }

    fn count_size(&self) -> usize {
        match self.code.len() {
            2 => 2,
            3 => 5,
            _ => 3,
        }
    }

    pub fn text(&self) -> Result<String> {
        Ok(format!(
            "{}{}",
            self.code,
            int_to_b64(self.count, self.count_size())?
        ))
    }

    pub fn binary(&self) -> Result<Vec<u8>> {
        b64_decode(&self.text()?)
    }

    pub(crate) fn parse_ascii(text: &[u8]) -> Result<(Self, usize)> {
        let short = || crate::Error("the text ends inside a count code".into());
        if text.first() != Some(&b'-') {
            return err("the text does not start with a count code");
        }
        let (hard, full) = match text.get(1).ok_or_else(short)? {
            b'A'..=b'Z' | b'a'..=b'z' => (2, 4),
            b'-' => (3, 8),
            b'_' => (5, 8),
            other => {
                return err(format!(
                    "'-{}' selects a count code table that is not defined",
                    *other as char
                ))
            }
        };
        let whole = text.get(..full).ok_or_else(short)?;
        if hard == 3 && !whole[2].is_ascii_alphabetic() {
            return err(format!(
                "'{}' is not a large count code",
                ascii(&whole[..3])
            ));
        }
        for &c in &whole[..hard] {
            value_of(c)?;
        }
        Ok((
            Self {
                code: ascii(&whole[..hard]),
                count: ascii_to_int(&whole[hard..])?,
            },
            full,
        ))
    }

    /// The count code at the head of `text`, and the characters it took.
    pub fn parse_text(text: &str) -> Result<(Self, usize)> {
        Self::parse_ascii(text.as_bytes())
    }

    /// The count code at the head of binary `bytes`, and the bytes it took.
    pub fn parse_binary(bytes: &[u8]) -> Result<(Self, usize)> {
        let front = head(bytes, 2)?;
        let size = if front.as_bytes()[1].is_ascii_alphabetic() {
            3
        } else {
            6
        };
        let Some(whole) = bytes.get(..size) else {
            return err("the bytes end inside a count code");
        };
        let (counter, _) = Self::parse_text(&b64_encode(whole))?;
        Ok((counter, size))
    }
}

/// A count code as text: `-` and a letter with a two-character count, or `--` and a letter with a
/// five-character count when the count is above 4,095.
pub fn counter(letter: char, count: usize) -> Result<String> {
    Counter::new(letter, count as u64)?.text()
}

/// The letter and count of the small or large count code at the head of `text`.
pub fn parse_counter(text: &str) -> Result<(char, usize)> {
    let (counter, _) = Counter::parse_text(text)?;
    if counter.is_genus_version() {
        return err("the text starts with a genus and version code, not a count");
    }
    Ok((counter.letter(), counter.count as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// The arithmetic gives what the table says, for every byte there is.
    #[test]
    fn a_character_has_the_value_the_alphabet_gives_it() {
        for c in 0..=255u8 {
            let place = ALPHABET.iter().position(|&a| a == c);
            assert_eq!(sextet(c), place.map_or(-1, |i| i as i16), "{c:#x}");
        }
        for (value, &c) in ALPHABET.iter().enumerate() {
            assert_eq!(character(value as u32), c);
            // Bits above the sixth are another character's.
            assert_eq!(character(value as u32 | 0xffff_ffc0), c);
        }
    }

    /// One wrong character is found and named wherever it stands, and so is a set unused bit.
    #[test]
    fn a_wrong_character_is_refused_at_every_place() {
        let bytes: Vec<u8> = (0..32).map(|i| i * 7 + 3).collect();
        for size in 0..=bytes.len() {
            let text = b64_encode(&bytes[..size]);
            assert_eq!(b64_decode(&text).unwrap(), &bytes[..size]);
            for at in 0..text.len() {
                let mut wrong = text.clone().into_bytes();
                wrong[at] = b'+';
                let refused = b64_decode_ascii(&wrong).unwrap_err().to_string();
                assert_eq!(refused, "'+' is not a Base64 URL-safe character");
            }
        }
        assert!(b64_decode("AB").is_err() && b64_decode("AAB").is_err());
    }

    #[test]
    fn primitives_are_equal_where_every_part_is() {
        let one = Primitive::new("A", &[7; 32]);
        assert!(one == one.clone());
        let mut last = [7; 32];
        last[31] = 6;
        let tag = |soft: &str| Primitive {
            code: "X".into(),
            soft: soft.into(),
            raw: vec![],
        };
        assert!(one != Primitive::new("A", &last));
        assert!(one != Primitive::new("A", &[7; 31]));
        assert!(one != Primitive::new("J", &[7; 32]));
        assert!(tag("abc") == tag("abc") && tag("abc") != tag("abd"));
    }
}
