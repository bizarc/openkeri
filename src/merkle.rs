//! A Merkle tree of digests, for the root a Merkle tree root seal carries.
//!
//! The KERI specification says the seal's `rd` is the root of a Merkle tree
//! of digests and leaves the construction of the tree to the seal's type.
//! It defines no type. This crate builds one: the tree of RFC 6962 and
//! RFC 9162 (Certificate Transparency), with any of the crate's digests in
//! the place of SHA-256. The choice is this crate's, not the
//! specification's, and a typed seal names it with [`TYPE`].
//!
//! - A leaf is hashed as the byte `0x00` followed by the leaf. A leaf here
//!   is a digest in its text form, so the leaf's own algorithm is covered.
//! - A node is hashed as the byte `0x01` followed by its left and right
//!   children's raw digests. The two prefixes keep a node from standing in
//!   for a leaf, which is the second-preimage protection the ACDC
//!   specification asks for.
//! - A tree of `n` leaves splits at the largest power of two below `n`.
//! - The root is a digest primitive whose code names the tree's algorithm.
//!
//! An inclusion proof is the audit path of RFC 9162: the digests of the
//! sibling subtrees from the leaf up. It shows one leaf is in the tree
//! without the other leaves.

use serde_json::{json, Value};

use crate::cesr;
use crate::digest;
use crate::error::{err, Result};
use crate::kel::Kel;
use crate::seal::Seal;

/// The type and version a typed seal gives a root of this tree: type `CTMT`, version 1.0.
pub const TYPE: &str = "YCTMTBAA";

fn leaf(code: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    digest::raw(code, &[&[0u8][..], bytes].concat())
}

fn node(code: &str, left: &[u8], right: &[u8]) -> Result<Vec<u8>> {
    digest::raw(code, &[&[1u8][..], left, right].concat())
}

/// The largest power of two below `n`, for `n` of two or more.
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn hash<L: AsRef<[u8]>>(code: &str, leaves: &[L]) -> Result<Vec<u8>> {
    match leaves {
        [] => err("a Merkle tree has at least one leaf"),
        [one] => leaf(code, one.as_ref()),
        _ => {
            let k = split(leaves.len());
            node(code, &hash(code, &leaves[..k])?, &hash(code, &leaves[k..])?)
        }
    }
}

fn path<L: AsRef<[u8]>>(
    code: &str,
    leaves: &[L],
    index: usize,
    out: &mut Vec<String>,
) -> Result<()> {
    if leaves.len() < 2 {
        return Ok(());
    }
    let k = split(leaves.len());
    let (inside, beside, at) = if index < k {
        (&leaves[..k], &leaves[k..], index)
    } else {
        (&leaves[k..], &leaves[..k], index - k)
    };
    path(code, inside, at, out)?;
    out.push(cesr::encode(code, &hash(code, beside)?)?);
    Ok(())
}

/// The root of the tree over `leaves`, in order, with the digest `code` names.
pub fn root<L: AsRef<[u8]>>(code: &str, leaves: &[L]) -> Result<String> {
    cesr::encode(code, &hash(code, leaves)?)
}

/// That one leaf is in a tree: the leaf's place, the number of leaves, and the digests of the
/// sibling subtrees from the leaf up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub index: usize,
    pub size: usize,
    pub path: Vec<String>,
}

/// The proof that the leaf at `index` is in the tree over `leaves`.
pub fn proof<L: AsRef<[u8]>>(code: &str, leaves: &[L], index: usize) -> Result<Proof> {
    if index >= leaves.len() {
        return err(format!(
            "the tree has {} leaves and no leaf {index}",
            leaves.len()
        ));
    }
    let mut out = Vec::new();
    path(code, leaves, index, &mut out)?;
    Ok(Proof {
        index,
        size: leaves.len(),
        path: out,
    })
}

impl Proof {
    /// The root the proof gives for a leaf, with the digest `code` names. Every digest of the
    /// path must be of that algorithm, and the path must be as long as the place and the size
    /// require.
    pub fn root(&self, code: &str, leaf_bytes: &[u8]) -> Result<String> {
        if self.index >= self.size {
            return err("the proof places its leaf outside the tree");
        }
        let (mut at, mut last) = (self.index, self.size - 1);
        let mut held = leaf(code, leaf_bytes)?;
        for step in &self.path {
            if digest::code_of(step) != Some(code) {
                return err(format!(
                    "the proof holds {step}, which is not a '{code}' digest"
                ));
            }
            let (_, sibling) = cesr::decode(step)?;
            if last == 0 {
                return err("the proof is longer than its tree is deep");
            }
            if at % 2 == 1 || at == last {
                held = node(code, &sibling, &held)?;
                while at % 2 == 0 && at != 0 {
                    at >>= 1;
                    last >>= 1;
                }
            } else {
                held = node(code, &held, &sibling)?;
            }
            at >>= 1;
            last >>= 1;
        }
        if last != 0 {
            return err("the proof is shorter than its tree is deep");
        }
        cesr::encode(code, &held)
    }

    /// The root the proof gives for a leaf that is a digest. The tree's algorithm is that of the
    /// path's digests, or the leaf's own where the tree is the one leaf.
    pub fn root_of(&self, leaf: &str) -> Result<String> {
        match self.path.first().map_or(leaf, String::as_str) {
            named if digest::code_of(named).is_some() => {
                self.root(digest::code_of(named).expect("a digest"), leaf.as_bytes())
            }
            _ => err(format!("'{leaf}' is not a digest")),
        }
    }

    /// Whether the proof shows the leaf in the tree with this root. The root's code names the
    /// algorithm.
    pub fn holds(&self, root: &str, leaf_bytes: &[u8]) -> bool {
        digest::code_of(root)
            .and_then(|code| self.root(code, leaf_bytes).ok())
            .is_some_and(|given| given == root)
    }

    /// The proof as a field map: the leaf's place `k` and the number of leaves `n`, both in hex,
    /// and the path `p`. The labels are this crate's: no specification gives a proof a form.
    pub fn to_json(&self) -> Value {
        json!({
            "k": format!("{:x}", self.index),
            "n": format!("{:x}", self.size),
            "p": self.path,
        })
    }

    /// The proof a field map is.
    pub fn read(value: &Value) -> Result<Self> {
        let number = |label: &str| -> Result<usize> {
            value[label]
                .as_str()
                .and_then(|text| usize::from_str_radix(text, 16).ok())
                .ok_or_else(|| crate::Error(format!("the proof's '{label}' is not a hex number")))
        };
        let Some(steps) = value["p"].as_array() else {
            return err("the proof's 'p' is not a list");
        };
        let path = steps
            .iter()
            .map(|step| match step.as_str() {
                Some(text) if digest::code_of(text).is_some() => Ok(text.to_string()),
                _ => err("an entry of the proof's path is not a digest"),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            index: number("k")?,
            size: number("n")?,
            path,
        })
    }
}

/// The Merkle tree root seal of a root.
pub fn seal(root: &str) -> Result<Seal> {
    Seal::root(root)
}

/// The typed seal of a root, which names this construction.
pub fn typed_seal(root: &str) -> Result<Seal> {
    Seal::typed(TYPE, root)
}

/// Whether the seal is of the root, as a Merkle tree root seal or a typed seal of this
/// construction.
pub(crate) fn names(seal: &Seal, root: &str) -> bool {
    match seal {
        Seal::Root { rd } => rd == root,
        Seal::Typed { t, d } => t == TYPE && d == root,
        _ => false,
    }
}

/// The sequence number of the first event of a log that anchors the root, in a Merkle tree root
/// seal or in a typed seal of this construction.
pub fn anchored(kel: &Kel, root: &str) -> Option<u128> {
    kel.seals()
        .find(|(_, seal)| names(seal, root))
        .map(|(sn, _)| sn)
}
