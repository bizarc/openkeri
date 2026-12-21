//! CESR-native messages: a message written as count codes and primitives,
//! with no JSON, CBOR or MessagePack around it.
//!
//! A message with fixed fields (`-F`) holds its field values in the order
//! its type sets, with no labels: the key events and the receipt. A message
//! that is a field map (`-G`) holds a label before each value: the ACDC.
//! Inside either, a list is a `-J` group, a map is an `-I` group, and a seal
//! is a group of its own kind.
//!
//! | value | written as |
//! |---|---|
//! | version | `0O`, the protocol, its version and the code table's version |
//! | message type, configuration trait | a tag |
//! | digest, identifier, key | the primitive as it stands |
//! | sequence number, simple threshold | the smallest number code that holds it |
//! | weighted threshold | Base64 text: `s` for `/`, `c` between weights, `a` between clauses, `k` and `v` for a nested clause |
//! | label | a tag, or Base64 text when it is longer than eleven characters |
//!
//! The field encodings follow the KERI specification's annex "Native CESR
//! Encodings of KERI Messages", and keripy where the annex is silent. The
//! routed messages (`qry`, `rpy`, `pro`, `bar`, `xip`, `exn`) are written
//! under `-F` with a date and time, a route with `-` for each `/`, and
//! their `q` and `a` blocks as field maps. The ACDC with fixed fields (`act`, `acg`), the
//! section messages (`sch`, `att`, `agg`, `edg`, `rul`) and the registry
//! events (`rip`, `upd`, `bup`) are written under `-F`, with every field
//! present. An aggregate section is its identifier or a `-J` list.

use serde_json::{Map, Number, Value};

use crate::cesr::{self, Counter, Primitive};
use crate::error::{err, Result};
use crate::said::{Kind, Sad, Version};

const NULL: &str = "1AAK";
const NO: &str = "1AAL";
const YES: &str = "1AAM";
const ESCAPE: &str = "1AAO";
const EMPTY: &str = "1AAP";

/// The number codes, each with the bytes it holds, smallest first.
const NUMBERS: [(&str, usize); 8] = [
    ("M", 2),
    ("0H", 4),
    ("R", 5),
    ("N", 8),
    ("S", 11),
    ("T", 14),
    ("0A", 16),
    ("U", 17),
];

/// The top-level fields of each version 2 KERI message this module writes, in order.
pub fn keri_fields(ilk: &str) -> Option<&'static [&'static str]> {
    Some(match ilk {
        "icp" => &[
            "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a",
        ],
        "dip" => &[
            "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di",
        ],
        "rot" | "drt" => &[
            "v", "t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "c", "a",
        ],
        "ixn" => &["v", "t", "d", "i", "s", "p", "a"],
        "rct" => &["v", "t", "d", "i", "s"],
        "qry" | "pro" => &["v", "t", "d", "i", "dt", "r", "rr", "q"],
        "rpy" | "bar" => &["v", "t", "d", "i", "dt", "r", "a"],
        "xip" => &["v", "t", "d", "u", "i", "ri", "dt", "r", "q", "a"],
        "exn" => &["v", "t", "d", "i", "ri", "x", "p", "dt", "r", "q", "a"],
        _ => return None,
    })
}

/// Whether a message type is one of the six routed ones.
pub fn is_routed(ilk: &str) -> bool {
    matches!(ilk, "qry" | "rpy" | "pro" | "bar" | "xip" | "exn")
}

/// A route or return route. Where it holds only Base64 characters and `/`, and no `-`, each `/`
/// is written `-` and the result is Base64 text; any other route is written as bytes.
pub fn route(text: &str) -> Result<String> {
    if text.is_empty() {
        return Ok(EMPTY.into());
    }
    let plain = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'/');
    // Base64 text of a whole number of quadlets that starts with 'A' does not read back the same.
    let ambiguous = text.starts_with('A') && text.len().is_multiple_of(4);
    if plain && !ambiguous {
        Primitive::base64_text(&text.replace('/', "-"))?.text()
    } else {
        Primitive::variable('B', text.as_bytes())?.text()
    }
}

/// The route a primitive holds.
pub fn route_of(p: &Primitive) -> Result<String> {
    if p.code == EMPTY {
        return Ok(String::new());
    }
    match family(&p.code) {
        Some('A') => Ok(p.as_base64_text()?.replace('-', "/")),
        Some('B') => String::from_utf8(p.raw.clone())
            .or_else(|_| err("the route in the message is not UTF-8")),
        _ => err(format!("expected a route, found a '{}' primitive", p.code)),
    }
}

/// The fields of the two ACDC message types with fixed fields: `act`, with an attribute section,
/// and `acg`, with an aggregate. Every field is present, and one with nothing to say is empty.
pub fn acdc_fixed_fields(ilk: &str) -> Option<&'static [&'static str]> {
    Some(match ilk {
        "act" => &["v", "t", "d", "u", "i", "rd", "s", "a", "e", "r"],
        "acg" => &["v", "t", "d", "u", "i", "rd", "s", "A", "e", "r"],
        _ => return None,
    })
}

/// The fields of the other ACDC messages, all with fixed fields: the section messages and the
/// registry events.
pub fn acdc_message_fields(ilk: &str) -> Option<&'static [&'static str]> {
    Some(match ilk {
        "sch" => &["v", "t", "d", "s"],
        "att" => &["v", "t", "d", "a"],
        "agg" => &["v", "t", "d", "A"],
        "edg" => &["v", "t", "d", "e"],
        "rul" => &["v", "t", "d", "r"],
        "rip" => &["v", "t", "d", "u", "i", "n", "dt"],
        "upd" => &["v", "t", "d", "rd", "n", "p", "dt", "td", "ts"],
        "bup" => &["v", "t", "d", "rd", "n", "p", "dt", "b"],
        _ => return None,
    })
}

/// The top-level fields an ACDC may hold, in the order they appear when present.
pub const ACDC_FIELDS: [&str; 11] = ["v", "t", "d", "u", "i", "rd", "s", "a", "A", "e", "r"];

fn enclose(letter: char, body: &str) -> Result<String> {
    if !body.len().is_multiple_of(4) {
        return err("a group holds whole quadlets, and this one does not");
    }
    Ok(format!("{}{body}", cesr::counter(letter, body.len() / 4)?))
}

fn is_placeholder(text: &str) -> bool {
    text.len() >= 44 && text.bytes().all(|b| b == b'#')
}

/// A primitive that is already text, written as it stands. The placeholder a digest is made over
/// passes too.
fn verbatim(text: &str) -> Result<String> {
    if is_placeholder(text) {
        return Ok(text.to_string());
    }
    match Primitive::parse_ascii(text.as_bytes()) {
        Ok((_, used)) if used == text.len() => Ok(text.to_string()),
        _ => err(format!("'{text}' is not one whole primitive")),
    }
}

pub(crate) fn number(hex: &str) -> Result<String> {
    let Ok(n) = u128::from_str_radix(hex, 16) else {
        return err(format!("'{hex}' is not a hex number of at most 128 bits"));
    };
    let bytes = n.to_be_bytes();
    let used = 16 - (n.leading_zeros() as usize) / 8;
    let (code, size) = NUMBERS
        .iter()
        .find(|(code, size)| *size >= used && !matches!(*code, "0H" | "0A"))
        .expect("17 bytes hold 128 bits");
    let mut raw = vec![0u8; size.saturating_sub(16)];
    raw.extend_from_slice(&bytes[16usize.saturating_sub(*size)..]);
    Primitive::new(code, &raw).text()
}

pub(crate) fn number_hex(p: &Primitive) -> Result<String> {
    if !NUMBERS.iter().any(|(code, _)| *code == p.code) {
        return err(format!("expected a number, found a '{}' primitive", p.code));
    }
    let split = p.raw.len().saturating_sub(16);
    if p.raw[..split].iter().any(|b| *b != 0) {
        return err("the number is over 128 bits");
    }
    let mut wide = [0u8; 16];
    let tail = &p.raw[split..];
    wide[16 - tail.len()..].copy_from_slice(tail);
    Ok(format!("{:x}", u128::from_be_bytes(wide)))
}

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// A weight as the threshold text holds it: `1s2` for a half, and a whole number for 0 or 1.
fn weight(text: &str) -> Result<String> {
    let bad = || crate::Error(format!("'{text}' is not a weight between 0 and 1"));
    let (n, d) = match text.split_once('/') {
        Some((n, d)) => (n, d),
        None => (text, "1"),
    };
    let n: u128 = n.parse().map_err(|_| bad())?;
    let d: u128 = d.parse().map_err(|_| bad())?;
    if d == 0 || n > d {
        return Err(bad());
    }
    let g = gcd(n, d);
    let (n, d) = (n / g, d / g);
    Ok(if d == 1 {
        n.to_string()
    } else {
        format!("{n}s{d}")
    })
}

fn clause(items: &[Value]) -> Result<String> {
    let mut parts = Vec::new();
    for item in items {
        parts.push(match item {
            Value::String(w) => weight(w)?,
            Value::Object(map) if map.len() == 1 => {
                let (key, nested) = map.iter().next().expect("one entry");
                let Value::Array(nested) = nested else {
                    return err("a nested threshold clause is a list of weights");
                };
                let inner = nested
                    .iter()
                    .map(|w| match w {
                        Value::String(w) => weight(w),
                        _ => err("a nested threshold clause holds weights only"),
                    })
                    .collect::<Result<Vec<_>>>()?;
                format!("{}k{}", weight(key)?, inner.join("v"))
            }
            _ => return err("a threshold clause holds weights and single-entry maps"),
        });
    }
    Ok(parts.join("c"))
}

fn threshold(value: &Value) -> Result<String> {
    match value {
        Value::String(hex) => number(hex),
        Value::Array(items) if items.is_empty() => err("a weighted threshold has a weight"),
        Value::Array(items) => {
            let text = if items.iter().all(Value::is_array) {
                items
                    .iter()
                    .map(|c| clause(c.as_array().expect("checked")))
                    .collect::<Result<Vec<_>>>()?
                    .join("a")
            } else {
                clause(items)?
            };
            Primitive::base64_text(&text)?.text()
        }
        _ => err("a threshold is a hex number or a list of weights"),
    }
}

fn threshold_value(p: &Primitive) -> Result<Value> {
    if NUMBERS.iter().any(|(code, _)| *code == p.code) {
        return Ok(Value::String(number_hex(p)?));
    }
    let text = p.as_base64_text()?;
    // Each weight is checked and reduced as the writer writes it, as keripy's `Tholder` reads a
    // native threshold: `2s4` reads as `1/2`, `1s1` as `1`, and `5s3` is refused.
    let fraction =
        |w: &str| -> Result<String> { Ok(weight(&w.replace('s', "/"))?.replace('s', "/")) };
    let weight = |w: &str| fraction(w).map(Value::String);
    let clauses = text
        .split('a')
        .map(|c| {
            c.split('c')
                .map(|e| match e.split_once('k') {
                    Some((key, nested)) => {
                        let nested = nested.split('v').map(weight).collect::<Result<Vec<_>>>()?;
                        let mut map = Map::new();
                        map.insert(fraction(key)?, Value::Array(nested));
                        Ok(Value::Object(map))
                    }
                    None => weight(e),
                })
                .collect::<Result<Vec<_>>>()
                .map(Value::Array)
        })
        .collect::<Result<Vec<_>>>();
    let mut clauses = clauses?;
    Ok(if clauses.len() == 1 {
        clauses.remove(0)
    } else {
        Value::Array(clauses)
    })
}

fn is_base64(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A field label: a tag, or Base64 text when it is longer than a tag.
fn label(text: &str) -> Result<String> {
    let name = text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    if !name {
        return err(format!(
            "'{text}' is not a label a native message can hold: letters, digits and '_', not starting with a digit"
        ));
    }
    text_value(text)
}

/// Text that is not a primitive: a tag or Base64 text where its characters allow, bytes otherwise.
///
/// Base64 text with no lead bytes reads a leading 'A' as filler, so text that starts with 'A' is
/// written with the escape '-' before it, where it would otherwise have no filler or one 'A' of
/// it; text that starts with '-' is escaped too, so that a reader strips exactly one. This is
/// keripy's rule (`Bexter._rawify`, which `Labeler` uses for labels and text); the CESR
/// specification gives none.
pub(crate) fn text_value(text: &str) -> Result<String> {
    if text.is_empty() {
        return Ok(EMPTY.into());
    }
    if is_base64(text) {
        if text.len() <= 11 {
            return Primitive::tag(text)?.text();
        }
        let filler = (4 - text.len() % 4) % 4;
        if (text.starts_with('A') && filler <= 1) || text.starts_with('-') {
            return Primitive::base64_text(&format!("-{text}"))?.text();
        }
        return Primitive::base64_text(text)?.text();
    }
    match text.len() {
        1 => Primitive::new("V", text.as_bytes()).text(),
        2 => Primitive::new("W", text.as_bytes()).text(),
        _ => Primitive::variable('B', text.as_bytes())?.text(),
    }
}

/// The family of a variable-size code: its last character, where the first is `4` to `9`.
fn family(code: &str) -> Option<char> {
    match code.as_bytes().first() {
        Some(b'4'..=b'9') => code.chars().last(),
        _ => None,
    }
}

fn is_tag(code: &str) -> bool {
    matches!(
        code,
        "0J" | "0K" | "X" | "1AAF" | "0L" | "0M" | "Y" | "1AAN" | "0N" | "0O" | "Z"
    )
}

/// The text a label or text primitive holds, or nothing where the primitive is something else.
pub(crate) fn text_of(p: &Primitive) -> Result<Option<String>> {
    let bytes = |raw: &[u8]| {
        String::from_utf8(raw.to_vec()).or_else(|_| err("the text in the message is not UTF-8"))
    };
    Ok(Some(match p.code.as_str() {
        EMPTY => String::new(),
        code if is_tag(code) => p.soft.clone(),
        "V" | "W" => bytes(&p.raw)?,
        code => match family(code) {
            // A leading '-' is the escape `text_value` writes, not part of the text.
            Some('A') => {
                let text = p.as_base64_text()?;
                match text.strip_prefix('-') {
                    Some(escaped) => escaped.to_string(),
                    None => text,
                }
            }
            Some('B') => bytes(&p.raw)?,
            _ => return Ok(None),
        },
    }))
}

fn escaped(code: &str) -> bool {
    matches!(code, NULL | NO | YES | ESCAPE | EMPTY | "V" | "W")
        || is_tag(code)
        || matches!(family(code), Some('A' | 'B' | 'H'))
}

/// A value inside a field map or list.
pub fn value(v: &Value) -> Result<String> {
    value_with(v, true)
}

fn value_with(v: &Value, strict: bool) -> Result<String> {
    Ok(match v {
        Value::Null => NULL.into(),
        Value::Bool(true) => YES.into(),
        Value::Bool(false) => NO.into(),
        Value::Number(n) => {
            let text = n.to_string().replace('.', "p");
            if !is_base64(&text) {
                return err(format!("the number {n} is not written in a native message"));
            }
            let over = text.len() % 4;
            let filled = format!("{}{text}", "A".repeat((4 - over) % 4));
            let lead = (3 - over) % 3;
            Primitive::variable('H', &cesr::b64_decode(&filled)?[lead..])?.text()?
        }
        Value::String(s) if is_placeholder(s) => s.clone(),
        Value::String(s) => match Primitive::parse_ascii(s.as_bytes()) {
            Ok((p, used)) if used == s.len() && !s.is_empty() => {
                if escaped(&p.code) {
                    format!("{ESCAPE}{s}")
                } else {
                    s.clone()
                }
            }
            _ => text_value(s)?,
        },
        Value::Array(items) => {
            let body = items
                .iter()
                .map(|item| value_with(item, strict))
                .collect::<Result<String>>()?;
            enclose('J', &body)?
        }
        Value::Object(map) => map_with(map, strict)?,
    })
}

/// A field map as an `-I` group: each label, then its value.
pub fn map(map: &Sad) -> Result<String> {
    map_with(map, true)
}

/// A schema block as an `-I` group. Its labels are JSON Schema's (`$id`, `$schema`), so they are
/// written as text and not held to the form of a field label.
pub fn schema_map(map: &Sad) -> Result<String> {
    map_with(map, false)
}

fn map_with(map: &Sad, strict: bool) -> Result<String> {
    let mut body = String::new();
    for (l, v) in map {
        body += &if strict { label(l)? } else { text_value(l)? };
        body += &value_with(v, strict)?;
    }
    enclose('I', &body)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
    /// How many groups hold the cursor's bytes, bounded by [`crate::stream::MAX_NESTING`].
    depth: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    fn at_group(&self) -> bool {
        self.rest().first() == Some(&b'-')
    }

    fn primitive(&mut self) -> Result<Primitive> {
        let (p, used) = Primitive::parse_ascii(self.rest())?;
        self.at += used;
        Ok(p)
    }

    /// The text of the next primitive, as it stands in the message.
    fn verbatim(&mut self) -> Result<String> {
        let start = self.at;
        self.primitive()?;
        Ok(String::from_utf8_lossy(&self.bytes[start..self.at]).into_owned())
    }

    /// The next group, which must be one of `letters`: its letter and a cursor over what it frames.
    fn group(&mut self, letters: &[char]) -> Result<(char, Cursor<'a>)> {
        let (counter, used) = Counter::parse_ascii(self.rest())?;
        let letter = counter.letter();
        if !letters.contains(&letter) {
            return err(format!(
                "expected a group of kind {letters:?}, found '{}'",
                counter.code
            ));
        }
        if self.depth >= crate::stream::MAX_NESTING {
            return err(format!(
                "the message nests groups deeper than {}",
                crate::stream::MAX_NESTING
            ));
        }
        let start = self.at + used;
        let end = start + counter.count as usize * 4;
        let Some(body) = self.bytes.get(start..end) else {
            return err(format!(
                "the group '{}' runs past the end of the message",
                counter.code
            ));
        };
        self.at = end;
        Ok((
            letter,
            Cursor {
                bytes: body,
                at: 0,
                depth: self.depth + 1,
            },
        ))
    }

    fn label(&mut self) -> Result<String> {
        let p = self.primitive()?;
        match text_of(&p)? {
            Some(text) => Ok(text),
            None => err(format!("expected a label, found a '{}' primitive", p.code)),
        }
    }

    fn value(&mut self) -> Result<Value> {
        if self.at_group() {
            let (letter, mut inner) = self.group(&['I', 'J'])?;
            if letter == 'J' {
                let mut items = Vec::new();
                while !inner.done() {
                    items.push(inner.value()?);
                }
                return Ok(Value::Array(items));
            }
            let mut map = Map::new();
            while !inner.done() {
                let l = inner.label()?;
                map.insert(l, inner.value()?);
            }
            return Ok(Value::Object(map));
        }
        let start = self.at;
        let p = self.primitive()?;
        Ok(match p.code.as_str() {
            ESCAPE => Value::String(self.verbatim()?),
            NULL => Value::Null,
            YES => Value::Bool(true),
            NO => Value::Bool(false),
            code if family(code) == Some('H') => {
                let z = cesr::sizes(code)?;
                let mut padded = vec![0u8; z.lead];
                padded.extend_from_slice(&p.raw);
                let text = cesr::b64_encode(&padded);
                let text = text.trim_start_matches('A').replace('p', ".");
                let n: Number = text
                    .parse()
                    .or_else(|_| err(format!("'{text}' in the message is not a decimal number")))?;
                Value::Number(n)
            }
            _ => match text_of(&p)? {
                Some(text) => Value::String(text),
                None => {
                    Value::String(String::from_utf8_lossy(&self.bytes[start..self.at]).into_owned())
                }
            },
        })
    }
}

/// The seal kinds: the letter of the group, and the fields of one seal in order.
const SEALS: [(char, &[&str]); 7] = [
    ('Q', &["d"]),
    ('R', &["rd"]),
    ('S', &["s", "d"]),
    ('T', &["i", "s", "d"]),
    ('U', &["i"]),
    ('V', &["bi", "d"]),
    ('W', &["t", "d"]),
];

/// A list of seals: consecutive seals of one kind share a group.
fn seals(items: &[Value]) -> Result<String> {
    let mut body = String::new();
    let mut open: Option<(char, String)> = None;
    for item in items {
        let kind = item.as_object().and_then(|seal| {
            SEALS
                .iter()
                .find(|(_, fields)| seal.keys().map(String::as_str).eq(fields.iter().copied()))
                .map(|(letter, fields)| (seal, *letter, *fields))
        });
        let Some((seal, letter, fields)) = kind else {
            return err(format!(
                "{item} is not a seal, and a native key event anchors seals only"
            ));
        };
        let mut text = String::new();
        for field in fields {
            let Some(Value::String(v)) = seal.get(*field) else {
                return err(format!("the seal's '{field}' is not text"));
            };
            text += &if *field == "s" {
                number(v)?
            } else {
                verbatim(v)?
            };
        }
        match &mut open {
            Some((current, group)) if *current == letter => *group += &text,
            _ => {
                if let Some((current, group)) = open.take() {
                    body += &enclose(current, &group)?;
                }
                open = Some((letter, text));
            }
        }
    }
    if let Some((current, group)) = open {
        body += &enclose(current, &group)?;
    }
    enclose('J', &body)
}

fn read_seals(cursor: &mut Cursor) -> Result<Value> {
    let letters: Vec<char> = SEALS.iter().map(|(l, _)| *l).collect();
    let (_, mut list) = cursor.group(&['J'])?;
    let mut out = Vec::new();
    while !list.done() {
        let (letter, mut group) = list.group(&letters)?;
        let fields = SEALS
            .iter()
            .find(|(l, _)| *l == letter)
            .expect("one of the letters")
            .1;
        while !group.done() {
            let mut seal = Map::new();
            for field in fields {
                let v = if *field == "s" {
                    number_hex(&group.primitive()?)?
                } else {
                    group.verbatim()?
                };
                seal.insert((*field).to_string(), Value::String(v));
            }
            out.push(Value::Object(seal));
        }
    }
    Ok(Value::Array(out))
}

fn version_tag(version: &Version) -> Result<String> {
    let Some((genus_major, genus_minor)) = version.genus else {
        return err(
            "a native message states the version of its code table, as a version 2 version string does",
        );
    };
    let n = cesr::int_to_b64;
    Primitive::tag(&format!(
        "{}{}{}{}{}",
        version.protocol,
        n(version.major as u64, 1)?,
        n(version.minor as u64, 2)?,
        n(genus_major as u64, 1)?,
        n(genus_minor as u64, 2)?
    ))?
    .text()
}

fn read_version(cursor: &mut Cursor, size: usize) -> Result<Version> {
    let p = cursor.primitive()?;
    let tag = &p.soft;
    if p.code != "0O" || tag.len() != 10 {
        return err("a native message starts with its protocol and versions, as a '0O' primitive");
    }
    let n = |part: &str| cesr::b64_to_int(part);
    Ok(Version {
        protocol: tag[..4].to_string(),
        major: n(&tag[4..5])? as u8,
        minor: n(&tag[5..7])? as u16,
        genus: Some((n(&tag[7..8])? as u8, n(&tag[8..10])? as u16)),
        kind: Kind::Cesr,
        size,
    })
}

fn strings(v: &Value, label: &str) -> Result<Vec<String>> {
    let Value::Array(items) = v else {
        return err(format!("the field '{label}' is not a list"));
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(s) => Ok(s.clone()),
            _ => err(format!(
                "the field '{label}' holds an entry that is not text"
            )),
        })
        .collect()
}

fn text<'a>(v: &'a Value, label: &str) -> Result<&'a str> {
    match v {
        Value::String(s) => Ok(s),
        _ => err(format!("the field '{label}' is not text")),
    }
}

fn list_of(items: Vec<String>) -> Result<String> {
    enclose('J', &items.concat())
}

/// A message in the native form. Its version string names the protocol and the versions; the size
/// and the kind in it are not written, since the count code and the first character state them.
pub fn write(sad: &Sad) -> Result<String> {
    let version = Version::parse(text(sad.get("v").unwrap_or(&Value::Null), "v")?)?;
    let ilk = sad.get("t").and_then(Value::as_str);
    match version.protocol.as_str() {
        "KERI" => {
            let ilk = ilk.unwrap_or("");
            let Some(fields) = keri_fields(ilk) else {
                return err(format!(
                    "a '{ilk}' message is not written in the native form by this crate"
                ));
            };
            if !sad.keys().map(String::as_str).eq(fields.iter().copied()) {
                return err(format!(
                    "the fields of a version 2 '{ilk}' message are {}, in that order",
                    fields.join(" ")
                ));
            }
            let mut body = String::new();
            for (l, v) in sad {
                body += &match l.as_str() {
                    "v" => version_tag(&version)?,
                    "t" => Primitive::tag(ilk)?.text()?,
                    // Only a routed message reads the empty code back as empty text; a key event's
                    // prior is a digest, so an empty one there is refused as no primitive.
                    "x" | "p" if is_routed(ilk) && text(v, l)?.is_empty() => EMPTY.to_string(),
                    "d" | "i" | "p" | "di" | "u" | "ri" | "x" => verbatim(text(v, l)?)?,
                    "dt" => cesr::datetime(text(v, l)?)?,
                    "r" | "rr" => route(text(v, l)?)?,
                    "q" | "a" if is_routed(ilk) => match v {
                        Value::Object(block) => map(block)?,
                        _ => {
                            return err(format!(
                                "the field '{l}' of a '{ilk}' message is a field map"
                            ))
                        }
                    },
                    "s" | "bt" => number(text(v, l)?)?,
                    "kt" | "nt" => threshold(v)?,
                    "k" | "n" | "b" | "ba" | "br" => list_of(
                        strings(v, l)?
                            .iter()
                            .map(|s| verbatim(s))
                            .collect::<Result<_>>()?,
                    )?,
                    "c" => list_of(
                        strings(v, l)?
                            .iter()
                            .map(|s| Primitive::tag(s)?.text())
                            .collect::<Result<_>>()?,
                    )?,
                    "a" => match v {
                        Value::Array(items) => seals(items)?,
                        _ => return err("a key event's 'a' is a list of seals"),
                    },
                    _ => unreachable!("the fields were checked"),
                };
            }
            enclose('F', &body)
        }
        "ACDC" => {
            let fixed = match ilk {
                None | Some("acm") => None,
                Some(ilk) => match acdc_fixed_fields(ilk).or_else(|| acdc_message_fields(ilk)) {
                    Some(fields) => Some(fields),
                    None => return err(format!(
                        "an ACDC message of type '{ilk}' is not written in the native form by this crate"
                    )),
                },
            };
            if let Some(fields) = fixed {
                if !sad.keys().map(String::as_str).eq(fields.iter().copied()) {
                    return err(format!(
                        "the fields of an '{}' message are {}, all present and in that order",
                        ilk.unwrap_or(""),
                        fields.join(" ")
                    ));
                }
            }
            let mut body = String::new();
            for (l, v) in sad {
                if fixed.is_none() {
                    body += &label(l)?;
                }
                body += &match l.as_str() {
                    "v" => version_tag(&version)?,
                    "t" => Primitive::tag(text(v, l)?)?.text()?,
                    "d" | "i" => verbatim(text(v, l)?)?,
                    "u" | "rd" | "p" | "td" | "b" => match text(v, l)? {
                        "" => EMPTY.to_string(),
                        held => verbatim(held)?,
                    },
                    "n" => number(text(v, l)?)?,
                    "dt" => cesr::datetime(text(v, l)?)?,
                    "ts" => text_value(text(v, l)?)?,
                    "s" => match v {
                        Value::Object(block) => schema_map(block)?,
                        _ => verbatim(text(v, l)?)?,
                    },
                    "a" | "e" | "r" => match v {
                        Value::Object(block) => map(block)?,
                        Value::String(held) if held.is_empty() => EMPTY.to_string(),
                        _ => verbatim(text(v, l)?)?,
                    },
                    "A" => match v {
                        Value::String(s) if s.is_empty() => EMPTY.to_string(),
                        Value::String(s) => verbatim(s)?,
                        Value::Array(_) => value(v)?,
                        _ => return err(
                            "an aggregate section is its identifier, or a list that starts with it",
                        ),
                    },
                    _ => return err(format!("'{l}' is not a top-level field of an ACDC")),
                };
            }
            enclose(if fixed.is_some() { 'F' } else { 'G' }, &body)
        }
        other => err(format!("'{other}' is not the KERI or ACDC protocol")),
    }
}

/// The field map a native message holds. The version string it is given states the size of the
/// message as it was read, and `CESR` as its kind. An `-I` group reads as a plain field map.
pub fn read(bytes: &[u8]) -> Result<Sad> {
    let mut outer = Cursor::new(bytes);
    let (letter, mut cursor) = outer.group(&['F', 'G', 'I'])?;
    if !outer.done() {
        return err("there are bytes after the end of the native message");
    }
    if letter == 'I' {
        return match Cursor::new(bytes).value()? {
            Value::Object(map) => Ok(map),
            _ => unreachable!("an '-I' group reads as a map"),
        };
    }
    let mut sad = Sad::new();
    if letter == 'G' && cursor.label()? != "v" {
        return err("a native field map message starts with its version, under the label 'v'");
    }
    let version = read_version(&mut cursor, bytes.len())?;
    sad.insert("v".into(), Value::String(version.text()?));
    match (version.protocol.as_str(), letter) {
        ("KERI", 'F') => {
            let ilk = cursor.label()?;
            let Some(fields) = keri_fields(&ilk) else {
                return err(format!(
                    "a native '{ilk}' message is not read by this crate"
                ));
            };
            for l in &fields[1..] {
                let v = match *l {
                    "t" => Value::String(ilk.clone()),
                    "x" | "p" if is_routed(&ilk) => {
                        let held = cursor.verbatim()?;
                        Value::String(if held == EMPTY { String::new() } else { held })
                    }
                    "d" | "i" | "p" | "di" | "u" | "ri" => Value::String(cursor.verbatim()?),
                    "dt" => Value::String(cesr::datetime_of(&cursor.verbatim()?)?),
                    "r" | "rr" => Value::String(route_of(&cursor.primitive()?)?),
                    "q" | "a" if is_routed(&ilk) => {
                        let (_, mut inner) = cursor.group(&['I'])?;
                        let mut block = Map::new();
                        while !inner.done() {
                            let l = inner.label()?;
                            block.insert(l, inner.value()?);
                        }
                        Value::Object(block)
                    }
                    "s" | "bt" => Value::String(number_hex(&cursor.primitive()?)?),
                    "kt" | "nt" => threshold_value(&cursor.primitive()?)?,
                    "k" | "n" | "b" | "ba" | "br" | "c" => {
                        let (_, mut list) = cursor.group(&['J'])?;
                        let mut items = Vec::new();
                        while !list.done() {
                            items.push(Value::String(if *l == "c" {
                                list.label()?
                            } else {
                                list.verbatim()?
                            }));
                        }
                        Value::Array(items)
                    }
                    "a" => read_seals(&mut cursor)?,
                    _ => unreachable!("every field of the table is read"),
                };
                sad.insert((*l).to_string(), v);
            }
        }
        ("ACDC", _) => {
            let mut fixed = None;
            if letter == 'F' {
                let ilk = cursor.label()?;
                let Some(fields) = acdc_fixed_fields(&ilk).or_else(|| acdc_message_fields(&ilk))
                else {
                    return err(format!(
                        "a native ACDC message of type '{ilk}' is not read by this crate"
                    ));
                };
                sad.insert("t".into(), Value::String(ilk));
                fixed = Some(fields[2..].iter());
            }
            loop {
                let l = match &mut fixed {
                    Some(fields) => match fields.next() {
                        Some(l) => (*l).to_string(),
                        None => break,
                    },
                    None if cursor.done() => break,
                    None => cursor.label()?,
                };
                let v = match l.as_str() {
                    "t" => Value::String(cursor.label()?),
                    "d" | "i" => Value::String(cursor.verbatim()?),
                    "u" | "rd" | "p" | "td" | "b" => {
                        let held = cursor.verbatim()?;
                        Value::String(if held == EMPTY { String::new() } else { held })
                    }
                    "n" => Value::String(number_hex(&cursor.primitive()?)?),
                    "dt" => Value::String(cesr::datetime_of(&cursor.verbatim()?)?),
                    "ts" => Value::String(cursor.label()?),
                    "s" | "a" | "e" | "r" | "A" if cursor.at_group() => cursor.value()?,
                    "A" => {
                        let held = cursor.verbatim()?;
                        Value::String(if held == EMPTY { String::new() } else { held })
                    }
                    "a" | "e" | "r" => {
                        let held = cursor.verbatim()?;
                        Value::String(if held == EMPTY { String::new() } else { held })
                    }
                    "s" => Value::String(cursor.verbatim()?),
                    _ => return err(format!("'{l}' is not a top-level field of an ACDC")),
                };
                sad.insert(l, v);
            }
            if letter == 'G' && !matches!(sad.get("t").and_then(Value::as_str), Some("acm")) {
                return err("a native ACDC field map states its message type, 'acm'");
            }
        }
        (protocol, _) => {
            return err(format!(
                "a native '{protocol}' message under '-{letter}' is not read by this crate"
            ))
        }
    }
    if !cursor.done() {
        return err("the native message holds more than its fields");
    }
    Ok(sad)
}
