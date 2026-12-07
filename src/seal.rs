//! Seals. A seal is a small field map that an event anchors in its `a` list,
//! or that rides as an attachment under its own count code. The
//! specification defines seven kinds, each with its labels in a fixed order:
//!
//! | kind | labels | count code |
//! |---|---|---|
//! | digest | `d` | `-Q` |
//! | Merkle tree root | `rd` | `-R` |
//! | source event | `s`, `d` | `-S` |
//! | key event | `i`, `s`, `d` | `-T` |
//! | latest establishment event | `i` | `-U` |
//! | registrar backer | `bi`, `d` | `-V` |
//! | typed digest | `t`, `d` | `-W` |

use serde_json::{json, Value};

use crate::cesr::{self, Primitive};
use crate::digest;
use crate::error::{err, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seal {
    /// The digest of some item outside the log: its SAID where it has one.
    Digest { d: String },
    /// The root of a Merkle tree of digests.
    Root { rd: String },
    /// An event of an identifier the context gives: its sequence number and digest.
    Source { s: u128, d: String },
    /// An event of another log: its identifier, sequence number and digest.
    Event { i: String, s: u128, d: String },
    /// The latest establishment event of an identifier, whichever it is when the seal is read.
    Last { i: String },
    /// A registrar backer and the digest of its metadata.
    Backer { bi: String, d: String },
    /// A digest with the type and version of its derivation: a `Y` primitive of seven characters.
    Typed { t: String, d: String },
}

/// The labels of each kind, in order.
const KINDS: [&[&str]; 7] = [
    &["d"],
    &["rd"],
    &["s", "d"],
    &["i", "s", "d"],
    &["i"],
    &["bi", "d"],
    &["t", "d"],
];

fn a_digest(text: &str) -> Result<String> {
    cesr::decode(text)?;
    if digest::code_of(text).is_none() {
        return err(format!("the seal names {text}, which is not a digest"));
    }
    Ok(text.to_string())
}

fn an_identifier(text: &str) -> Result<String> {
    cesr::decode(text)?;
    Ok(text.to_string())
}

fn a_type(text: &str) -> Result<String> {
    let (code, _) = cesr::decode(text)?;
    if code != "Y" || text.len() != 8 {
        return err(format!(
            "the seal's type '{text}' is not a 'Y' primitive of seven characters"
        ));
    }
    Ok(text.to_string())
}

fn hex(text: &str) -> Result<u128> {
    let plain = !text.is_empty()
        && (text == "0" || !text.starts_with('0'))
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    match u128::from_str_radix(text, 16) {
        Ok(n) if plain => Ok(n),
        _ => err(format!(
            "the seal's sequence number '{text}' is not a lowercase hex number without leading zeros"
        )),
    }
}

impl Seal {
    pub fn digest(d: &str) -> Result<Self> {
        Ok(Self::Digest { d: a_digest(d)? })
    }

    pub fn root(rd: &str) -> Result<Self> {
        Ok(Self::Root { rd: a_digest(rd)? })
    }

    pub fn source(s: u128, d: &str) -> Result<Self> {
        Ok(Self::Source { s, d: a_digest(d)? })
    }

    pub fn event(i: &str, s: u128, d: &str) -> Result<Self> {
        Ok(Self::Event {
            i: an_identifier(i)?,
            s,
            d: a_digest(d)?,
        })
    }

    pub fn last(i: &str) -> Result<Self> {
        Ok(Self::Last {
            i: an_identifier(i)?,
        })
    }

    pub fn backer(bi: &str, d: &str) -> Result<Self> {
        Ok(Self::Backer {
            bi: an_identifier(bi)?,
            d: a_digest(d)?,
        })
    }

    pub fn typed(t: &str, d: &str) -> Result<Self> {
        Ok(Self::Typed {
            t: a_type(t)?,
            d: a_digest(d)?,
        })
    }

    /// The seal as the field map an event's `a` list holds.
    pub fn to_json(&self) -> Value {
        match self {
            Self::Digest { d } => json!({ "d": d }),
            Self::Root { rd } => json!({ "rd": rd }),
            Self::Source { s, d } => json!({ "s": format!("{s:x}"), "d": d }),
            Self::Event { i, s, d } => json!({ "i": i, "s": format!("{s:x}"), "d": d }),
            Self::Last { i } => json!({ "i": i }),
            Self::Backer { bi, d } => json!({ "bi": bi, "d": d }),
            Self::Typed { t, d } => json!({ "t": t, "d": d }),
        }
    }

    /// The seal a field map is. The labels must be those of one kind, in its order, and each value
    /// of its type.
    pub fn read(value: &Value) -> Result<Self> {
        let Some(map) = value.as_object() else {
            return err("a seal is a field map");
        };
        let labels: Vec<&str> = map.keys().map(String::as_str).collect();
        let text = |label: &str| -> Result<&str> {
            map[label]
                .as_str()
                .ok_or_else(|| crate::Error(format!("the seal's '{label}' is not text")))
        };
        match labels.as_slice() {
            ["d"] => Self::digest(text("d")?),
            ["rd"] => Self::root(text("rd")?),
            ["s", "d"] => Self::source(hex(text("s")?)?, text("d")?),
            ["i", "s", "d"] => Self::event(text("i")?, hex(text("s")?)?, text("d")?),
            ["i"] => Self::last(text("i")?),
            ["bi", "d"] => Self::backer(text("bi")?, text("d")?),
            ["t", "d"] => Self::typed(text("t")?, text("d")?),
            _ if Self::misordered(value) => err(format!(
                "the seal's fields are out of order: {}",
                labels.join(", ")
            )),
            _ => err(format!(
                "the labels {} are not those of a seal",
                labels.join(", ")
            )),
        }
    }

    /// The seal a field map is, where it is one.
    pub fn of(value: &Value) -> Option<Self> {
        Self::read(value).ok()
    }

    /// Whether a field map has the labels of a kind of seal in another order.
    pub fn misordered(value: &Value) -> bool {
        let Some(map) = value.as_object() else {
            return false;
        };
        let labels: Vec<&str> = map.keys().map(String::as_str).collect();
        KINDS.iter().any(|kind| {
            kind.len() == labels.len()
                && kind.iter().all(|l| labels.contains(l))
                && **kind != *labels.as_slice()
        })
    }

    /// The letter of the seal's count code in the version 2.00 table.
    pub fn letter(&self) -> char {
        match self {
            Self::Digest { .. } => 'Q',
            Self::Root { .. } => 'R',
            Self::Source { .. } => 'S',
            Self::Event { .. } => 'T',
            Self::Last { .. } => 'U',
            Self::Backer { .. } => 'V',
            Self::Typed { .. } => 'W',
        }
    }

    /// The seal's primitives, as they follow its count code in an attachment.
    pub fn primitives(&self) -> String {
        match self {
            Self::Digest { d } => d.clone(),
            Self::Root { rd } => rd.clone(),
            Self::Source { s, d } => format!("{}{d}", cesr::number(*s)),
            Self::Event { i, s, d } => format!("{i}{}{d}", cesr::number(*s)),
            Self::Last { i } => i.clone(),
            Self::Backer { bi, d } => format!("{bi}{d}"),
            Self::Typed { t, d } => format!("{t}{d}"),
        }
    }

    /// The seals an attachment group under `letter` of the version 2.00 table holds.
    pub fn from_primitives(letter: char, primitives: &[Primitive]) -> Result<Vec<Self>> {
        let per = match letter {
            'Q' | 'R' | 'U' => 1,
            'S' | 'V' | 'W' => 2,
            'T' => 3,
            _ => return err(format!("'-{letter}' is not a seal count code")),
        };
        if !primitives.len().is_multiple_of(per) {
            return err(format!("the group '-{letter}' does not hold whole seals"));
        }
        let number = |p: &Primitive| -> Result<u128> {
            let hex = crate::native::number_hex(p)?;
            Ok(u128::from_str_radix(&hex, 16).expect("a hex number of at most 128 bits"))
        };
        primitives
            .chunks(per)
            .map(|item| match letter {
                'Q' => Self::digest(&item[0].text()?),
                'R' => Self::root(&item[0].text()?),
                'S' => Self::source(number(&item[0])?, &item[1].text()?),
                'T' => Self::event(&item[0].text()?, number(&item[1])?, &item[2].text()?),
                'U' => Self::last(&item[0].text()?),
                'V' => Self::backer(&item[0].text()?, &item[1].text()?),
                _ => Self::typed(&item[0].text()?, &item[1].text()?),
            })
            .collect()
    }
}
