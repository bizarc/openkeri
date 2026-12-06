//! CESR text codes: a primitive is a code followed by its bytes in URL-safe
//! Base64, sized so every primitive is a whole number of four-character
//! groups. This module holds the codes the crate uses and no others:
//!
//! | code | primitive | bytes |
//! |---|---|---|
//! | `A` | Ed25519 seed | 32 |
//! | `B` | Ed25519 public key of a non-transferable identifier | 32 |
//! | `D` | Ed25519 public key | 32 |
//! | `E` | Blake3-256 digest | 32 |
//! | `0A` | a 16-byte number or nonce | 16 |
//! | `0B` | Ed25519 signature | 64 |
//!
//! An indexed signature carries the index of its key in the event's key list
//! (`A`, `B`, and the two-character-index forms `2A`, `2B`). A counter
//! (`-A`, `-B`, `-C`, `-G`) says how many primitives or groups follow.

use crate::error::{err, Result};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub const SEED: &str = "A";
pub const KEY_NON_TRANSFERABLE: &str = "B";
pub const KEY: &str = "D";
pub const DIGEST: &str = "E";
pub const NUMBER: &str = "0A";
pub const SIGNATURE: &str = "0B";

fn value_of(c: u8) -> Result<u32> {
    match ALPHABET.iter().position(|&a| a == c) {
        Some(i) => Ok(i as u32),
        None => err(format!(
            "'{}' is not a Base64 URL-safe character",
            c as char
        )),
    }
}

/// URL-safe Base64 without padding.
pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// The bytes of URL-safe Base64 text without padding. Unused trailing bits must be zero.
pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return err("Base64 text of this length encodes no whole number of bytes");
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value_of(c)? << (18 - 6 * i);
        }
        let whole = chunk.len() - 1;
        for i in 0..whole {
            out.push((n >> (16 - 8 * i)) as u8);
        }
        if whole < 3 && n & ((1 << (8 * (3 - whole))) - 1) != 0 {
            return err("Base64 text has non-zero unused bits");
        }
    }
    Ok(out)
}

/// A non-negative integer as `length` Base64 characters, most significant first.
pub fn int_to_b64(mut n: u64, length: usize) -> Result<String> {
    let mut chars = vec![b'A'; length];
    for slot in chars.iter_mut().rev() {
        *slot = ALPHABET[(n & 63) as usize];
        n >>= 6;
    }
    if n != 0 {
        return err("the number does not fit its Base64 field");
    }
    Ok(String::from_utf8(chars).expect("alphabet is ASCII"))
}

pub fn b64_to_int(text: &str) -> Result<u64> {
    let mut n = 0u64;
    for &c in text.as_bytes() {
        n = n << 6 | value_of(c)? as u64;
    }
    Ok(n)
}

/// The raw size in bytes of each primitive code this crate reads.
fn raw_size(code: &str) -> Result<usize> {
    match code {
        SEED | KEY_NON_TRANSFERABLE | KEY | DIGEST => Ok(32),
        NUMBER => Ok(16),
        SIGNATURE => Ok(64),
        _ => err(format!("the code '{code}' is not one this crate reads")),
    }
}

/// The code at the head of a primitive: one character, or two when the first is `0`.
fn code_of(text: &str) -> Result<&str> {
    let size = match text.as_bytes().first() {
        Some(b'0') => 2,
        Some(c) if c.is_ascii_alphabetic() => 1,
        _ => return err("the text does not start with a primitive code"),
    };
    text.get(..size)
        .ok_or_else(|| crate::Error("the text ends inside a primitive code".into()))
}

/// The full size in characters of a primitive with this code.
pub fn full_size(code: &str) -> Result<usize> {
    Ok((raw_size(code)? + code.len() % 4).div_ceil(3) * 4)
}

/// A primitive: `code` then `raw`. The bytes are left-padded with as many zero
/// bytes as the code has characters (modulo four), encoded, and the code
/// written over the characters the padding made.
pub fn encode(code: &str, raw: &[u8]) -> Result<String> {
    if raw.len() != raw_size(code)? {
        return err(format!(
            "the code '{code}' takes {} bytes, not {}",
            raw_size(code)?,
            raw.len()
        ));
    }
    let pad = code.len() % 4;
    if !(raw.len() + pad).is_multiple_of(3) {
        return err(format!(
            "the code '{code}' does not fit {} bytes",
            raw.len()
        ));
    }
    let mut padded = vec![0u8; pad];
    padded.extend_from_slice(raw);
    Ok(format!("{code}{}", &b64_encode(&padded)[pad..]))
}

/// The code and bytes of a primitive that is the whole of `text`.
pub fn decode(text: &str) -> Result<(&str, Vec<u8>)> {
    let code = code_of(text)?;
    if text.len() != full_size(code)? {
        return err(format!(
            "a '{code}' primitive is {} characters, not {}",
            full_size(code)?,
            text.len()
        ));
    }
    let pad = code.len() % 4;
    let padded = b64_decode(&format!("{}{}", "A".repeat(pad), &text[pad..]))?;
    if text.len() < pad || padded[..pad].iter().any(|&b| b != 0) {
        return err("the primitive has non-zero padding bits");
    }
    Ok((code, padded[pad..].to_vec()))
}

/// The bytes of a primitive that must carry `code`.
pub fn decode_as(code: &str, text: &str) -> Result<Vec<u8>> {
    let (found, raw) = decode(text)?;
    if found != code {
        return err(format!("expected a '{code}' primitive, found '{found}'"));
    }
    Ok(raw)
}

/// The Blake3-256 digest of `bytes`, as an `E` primitive.
pub fn digest(bytes: &[u8]) -> String {
    encode(DIGEST, blake3::hash(bytes).as_bytes()).expect("32 bytes fit the digest code")
}

/// A sequence number as a `0A` primitive: sixteen bytes, big-endian.
pub fn number(n: u64) -> String {
    encode(NUMBER, &(n as u128).to_be_bytes()).expect("16 bytes fit the number code")
}

pub fn number_of(text: &str) -> Result<u64> {
    let raw = decode_as(NUMBER, text)?;
    let n = u128::from_be_bytes(raw.try_into().expect("16 bytes"));
    u64::try_from(n).or_else(|_| err("the sequence number is too large"))
}

/// A signature with the index of the key that made it. `ondex` is the index of
/// that key's digest in the prior event's next-key list: the same as `index`
/// in the plain form, absent when the key was not committed to there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSignature {
    pub index: u32,
    pub ondex: Option<u32>,
    pub raw: Vec<u8>,
}

impl IndexedSignature {
    pub fn both(index: u32, raw: Vec<u8>) -> Self {
        Self {
            index,
            ondex: Some(index),
            raw,
        }
    }

    pub fn encode(&self) -> Result<String> {
        if self.raw.len() != 64 {
            return err("an Ed25519 signature is 64 bytes");
        }
        let mut padded = vec![0u8; 2];
        padded.extend_from_slice(&self.raw);
        let body = &b64_encode(&padded)[2..];
        let head = match self.ondex {
            Some(o) if o == self.index && self.index < 64 => {
                format!("A{}", int_to_b64(self.index as u64, 1)?)
            }
            None if self.index < 64 => format!("B{}", int_to_b64(self.index as u64, 1)?),
            Some(o) => format!(
                "2A{}{}",
                int_to_b64(self.index as u64, 2)?,
                int_to_b64(o as u64, 2)?
            ),
            None => format!("2B{}AA", int_to_b64(self.index as u64, 2)?),
        };
        Ok(format!("{head}{body}"))
    }

    /// The indexed signature at the head of `text`, and the characters it took.
    pub fn parse(text: &str) -> Result<(Self, usize)> {
        let short = |size: usize| {
            crate::Error(format!(
                "the text ends inside an indexed signature of {size} characters"
            ))
        };
        let (head, size, index, ondex) = match text.as_bytes().first() {
            Some(b'A') | Some(b'B') => {
                let t = text.get(..88).ok_or_else(|| short(88))?;
                let index = b64_to_int(&t[1..2])? as u32;
                (
                    2,
                    88,
                    index,
                    if t.starts_with('A') {
                        Some(index)
                    } else {
                        None
                    },
                )
            }
            Some(b'2') => {
                let t = text.get(..92).ok_or_else(|| short(92))?;
                let index = b64_to_int(&t[2..4])? as u32;
                let ondex = b64_to_int(&t[4..6])? as u32;
                match &t[..2] {
                    "2A" => (6, 92, index, Some(ondex)),
                    "2B" => (6, 92, index, None),
                    other => {
                        return err(format!(
                            "the indexed signature code '{other}' is not one this crate reads"
                        ))
                    }
                }
            }
            _ => return err("the text does not start with an indexed Ed25519 signature"),
        };
        let padded = b64_decode(&format!("AA{}", &text[head..size]))?;
        if padded[..2] != [0, 0] {
            return err("the indexed signature has non-zero padding bits");
        }
        Ok((
            Self {
                index,
                ondex,
                raw: padded[2..].to_vec(),
            },
            size,
        ))
    }
}

/// A counter: `-` and a letter, then the count as two Base64 characters.
pub fn counter(letter: char, count: usize) -> Result<String> {
    Ok(format!("-{letter}{}", int_to_b64(count as u64, 2)?))
}

/// The letter and count of the counter at the head of `text`.
pub fn parse_counter(text: &str) -> Result<(char, usize)> {
    let t = text
        .get(..4)
        .ok_or_else(|| crate::Error("the text ends inside a counter".into()))?;
    if !t.starts_with('-') {
        return err("the text does not start with a counter");
    }
    Ok((t.as_bytes()[1] as char, b64_to_int(&t[2..])? as usize))
}
