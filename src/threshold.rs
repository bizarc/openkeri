//! Signing thresholds. A simple threshold is a count of signatures. A
//! weighted threshold gives each key a fraction, in one or more clauses: a
//! clause is met when the weights of the keys that signed sum to one or more,
//! and the threshold is met when every clause is. Keys are numbered across
//! the clauses in order. A weight may itself stand over a list of weights,
//! one layer deep: the keys of that list earn the one weight together, when
//! their own weights sum to one or more.

use serde_json::{Map, Value};

use crate::error::{err, Result};

/// One entry of a clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Weight {
    /// The weight of one key: a numerator and a denominator.
    Key(u64, u64),
    /// A weight over a group of keys, each with its own weight. The group's weight counts toward
    /// the clause when the weights of its keys that signed sum to one or more.
    Group((u64, u64), Vec<(u64, u64)>),
}

impl Weight {
    /// How many keys the entry stands for.
    pub fn keys(&self) -> usize {
        match self {
            Self::Key(..) => 1,
            Self::Group(_, inner) => inner.len(),
        }
    }
}

impl From<(u64, u64)> for Weight {
    fn from((n, d): (u64, u64)) -> Self {
        Self::Key(n, d)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Threshold {
    Simple(u64),
    /// Clauses of weights.
    Weighted(Vec<Vec<Weight>>),
}

fn weight(text: &str) -> Result<(u64, u64)> {
    let parsed = match text.split_once('/') {
        Some((n, d)) => n.parse().ok().zip(d.parse().ok()),
        None => text.parse().ok().map(|n| (n, 1)),
    };
    match parsed {
        Some((n, d)) if d != 0 && n <= d => Ok((n, d)),
        _ => err(format!("'{text}' is not a weight between 0 and 1")),
    }
}

fn plain(items: &[Value]) -> Result<Vec<(u64, u64)>> {
    let weights: Vec<(u64, u64)> = items
        .iter()
        .map(|v| match v {
            Value::String(s) => weight(s),
            _ => err("a weight inside a group of weights is written as text, for example \"1/2\""),
        })
        .collect::<Result<_>>()?;
    if !meets(&weights, &mut (0..weights.len())) {
        return err("the weights of a group sum to less than one");
    }
    Ok(weights)
}

fn clause(items: &[Value]) -> Result<Vec<Weight>> {
    let weights: Vec<Weight> = items
        .iter()
        .map(|v| match v {
            Value::String(s) => weight(s).map(|(n, d)| Weight::Key(n, d)),
            Value::Object(map) if map.len() == 1 => {
                let (over, inner) = map.iter().next().expect("one entry");
                match inner {
                    Value::Array(inner) if !inner.is_empty() => {
                        Ok(Weight::Group(weight(over)?, plain(inner)?))
                    }
                    _ => err("a weight over a group holds a list of weights"),
                }
            }
            _ => err("a weight is text, for example \"1/2\", or one weight over a list of weights"),
        })
        .collect::<Result<_>>()?;
    // A clause no set of signatures can meet is refused.
    let tops: Vec<(u64, u64)> = weights
        .iter()
        .map(|w| match w {
            Weight::Key(n, d) => (*n, *d),
            Weight::Group(over, _) => *over,
        })
        .collect();
    if !meets(&tops, &mut (0..tops.len())) {
        return err("the weights of a clause sum to less than one");
    }
    Ok(weights)
}

/// Whether the weights at `indices` (positions in this clause) sum to one or more, exactly.
fn meets(weights: &[(u64, u64)], indices: &mut dyn Iterator<Item = usize>) -> bool {
    // Sum as a fraction over the least common denominator, in 128 bits while it fits. Weights
    // whose denominators share no factors can outgrow 128 bits; the sum then goes on exactly in
    // as many words as it needs, so no weight a controller may state is refused or misread.
    let (mut num, mut den) = (0u128, 1u128);
    let mut indices = indices.peekable();
    while let Some(&i) = indices.peek() {
        let (n, d) = (weights[i].0 as u128, weights[i].1 as u128);
        let (Some(next_num), Some(next_den)) = (
            num.checked_mul(d)
                .and_then(|a| n.checked_mul(den).and_then(|b| a.checked_add(b))),
            den.checked_mul(d),
        ) else {
            return meets_exactly(weights, num, den, &mut indices);
        };
        indices.next();
        let g = gcd(next_num, next_den);
        num = next_num / g;
        den = next_den / g;
    }
    num >= den
}

/// The rest of [`meets`], from the sum `num / den` so far, in unsigned integers of any size.
fn meets_exactly(
    weights: &[(u64, u64)],
    num: u128,
    den: u128,
    indices: &mut dyn Iterator<Item = usize>,
) -> bool {
    let mut num = Big::from(num);
    let mut den = Big::from(den);
    for i in indices {
        let (n, d) = weights[i];
        num = num.times(d).plus(&den.times(n));
        den = den.times(d);
    }
    num.at_least(&den)
}

/// An unsigned integer of any size: 64-bit words, least significant first, with no zero words
/// at the top.
struct Big(Vec<u64>);

impl From<u128> for Big {
    fn from(n: u128) -> Self {
        let mut big = Big(vec![n as u64, (n >> 64) as u64]);
        big.trim();
        big
    }
}

impl Big {
    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn times(&self, m: u64) -> Big {
        let mut out = Vec::with_capacity(self.0.len() + 1);
        let mut carry = 0u128;
        for &w in &self.0 {
            let t = w as u128 * m as u128 + carry;
            out.push(t as u64);
            carry = t >> 64;
        }
        out.push(carry as u64);
        let mut big = Big(out);
        big.trim();
        big
    }

    fn plus(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.0.len().max(other.0.len()) + 1);
        let mut carry = 0u128;
        for k in 0..self.0.len().max(other.0.len()) {
            let t = *self.0.get(k).unwrap_or(&0) as u128
                + *other.0.get(k).unwrap_or(&0) as u128
                + carry;
            out.push(t as u64);
            carry = t >> 64;
        }
        out.push(carry as u64);
        let mut big = Big(out);
        big.trim();
        big
    }

    fn at_least(&self, other: &Big) -> bool {
        if self.0.len() != other.0.len() {
            return self.0.len() > other.0.len();
        }
        for k in (0..self.0.len()).rev() {
            if self.0[k] != other.0[k] {
                return self.0[k] > other.0[k];
            }
        }
        true
    }
}

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 {
        a.max(1)
    } else {
        gcd(b, a % b)
    }
}

impl Threshold {
    /// A threshold as an event writes it: a hex number, a list of weights, or a list of such lists.
    pub fn from_json(value: &Value) -> Result<Self> {
        match value {
            Value::String(s) => match u64::from_str_radix(s, 16) {
                Ok(n) if !s.is_empty() => Ok(Self::Simple(n)),
                _ => err(format!("'{s}' is not a hex threshold")),
            },
            Value::Array(items) if items.is_empty() => err("a weighted threshold has no weights"),
            Value::Array(items) if items.iter().all(Value::is_array) => {
                let clauses = items
                    .iter()
                    .map(|c| clause(c.as_array().expect("checked")))
                    .collect::<Result<_>>()?;
                Ok(Self::Weighted(clauses))
            }
            Value::Array(items) => Ok(Self::Weighted(vec![clause(items)?])),
            _ => err("a threshold is a hex number or a list of weights"),
        }
    }

    pub fn to_json(&self) -> Value {
        let one = |&(n, d): &(u64, u64)| -> String {
            if d == 1 {
                n.to_string()
            } else {
                format!("{n}/{d}")
            }
        };
        let text = |c: &Vec<Weight>| -> Value {
            c.iter()
                .map(|w| match w {
                    Weight::Key(n, d) => Value::String(one(&(*n, *d))),
                    Weight::Group(over, inner) => {
                        let mut map = Map::new();
                        map.insert(
                            one(over),
                            inner.iter().map(|w| Value::String(one(w))).collect(),
                        );
                        Value::Object(map)
                    }
                })
                .collect()
        };
        match self {
            Self::Simple(n) => Value::String(format!("{n:x}")),
            Self::Weighted(clauses) if clauses.len() == 1 => text(&clauses[0]),
            Self::Weighted(clauses) => clauses.iter().map(text).collect(),
        }
    }

    /// How many keys the threshold is written for; a simple threshold fits any list at least as long as its count.
    pub fn fits(&self, keys: usize) -> bool {
        match self {
            Self::Simple(n) => *n as usize <= keys,
            Self::Weighted(clauses) => {
                clauses.iter().flatten().map(Weight::keys).sum::<usize>() == keys
            }
        }
    }

    /// Whether signatures by the keys at `indices` meet the threshold. Repeated indices count once.
    pub fn satisfied_by(&self, indices: &[u32]) -> bool {
        let mut seen: Vec<usize> = indices.iter().map(|&i| i as usize).collect();
        seen.sort_unstable();
        seen.dedup();
        match self {
            Self::Simple(n) => seen.len() as u64 >= *n,
            Self::Weighted(clauses) => {
                let mut start = 0;
                clauses.iter().all(|weights| {
                    // The weights this clause earns: a key's when it signed, a group's when the
                    // keys of the group that signed carry it.
                    let mut earned = Vec::new();
                    for entry in weights {
                        let end = start + entry.keys();
                        let signed = seen.iter().filter(|&&i| i >= start && i < end);
                        match entry {
                            Weight::Key(n, d) => {
                                if signed.count() > 0 {
                                    earned.push((*n, *d));
                                }
                            }
                            Weight::Group(over, inner) => {
                                if meets(inner, &mut signed.map(|&i| i - start)) {
                                    earned.push(*over);
                                }
                            }
                        }
                        start = end;
                    }
                    meets(&earned, &mut (0..earned.len()))
                })
            }
        }
    }
}
