//! Signing thresholds. A simple threshold is a count of signatures. A
//! weighted threshold gives each key a fraction, in one or more clauses: a
//! clause is met when the weights of the keys that signed sum to one or more,
//! and the threshold is met when every clause is. Keys are numbered across
//! the clauses in order.

use serde_json::Value;

use crate::error::{err, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Threshold {
    Simple(u64),
    /// Clauses of weights, each a numerator and a denominator.
    Weighted(Vec<Vec<(u64, u64)>>),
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

fn clause(items: &[Value]) -> Result<Vec<(u64, u64)>> {
    let weights: Vec<(u64, u64)> = items
        .iter()
        .map(|v| match v {
            Value::String(s) => weight(s),
            _ => err("a weight is written as text, for example \"1/2\""),
        })
        .collect::<Result<_>>()?;
    // A clause no set of signatures can meet is refused.
    if !meets(&weights, &mut (0..weights.len())) {
        return err("the weights of a clause sum to less than one");
    }
    Ok(weights)
}

/// Whether the weights at `indices` (positions in this clause) sum to one or more, exactly.
fn meets(weights: &[(u64, u64)], indices: &mut dyn Iterator<Item = usize>) -> bool {
    // Sum as a fraction over the least common denominator, in 128 bits.
    let (mut num, mut den) = (0u128, 1u128);
    for i in indices {
        let (n, d) = (weights[i].0 as u128, weights[i].1 as u128);
        num = num * d + n * den;
        den *= d;
        let g = gcd(num, den);
        num /= g;
        den /= g;
    }
    num >= den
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
        let text = |c: &Vec<(u64, u64)>| -> Value {
            c.iter()
                .map(|&(n, d)| {
                    Value::String(if d == 1 {
                        n.to_string()
                    } else {
                        format!("{n}/{d}")
                    })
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
            Self::Weighted(clauses) => clauses.iter().map(Vec::len).sum::<usize>() == keys,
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
                    let end = start + weights.len();
                    let ok = meets(
                        weights,
                        &mut seen
                            .iter()
                            .filter(|&&i| i >= start && i < end)
                            .map(|&i| i - start),
                    );
                    start = end;
                    ok
                })
            }
        }
    }
}
