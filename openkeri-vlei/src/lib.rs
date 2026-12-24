//! Whether a credential is a valid vLEI: of which type, for which legal entity, under which root,
//! and why or why not.
//!
//! [`openkeri`] verifies a chain of credentials: signatures, digests, delegation, registries,
//! schemas and edges. It does not know what a vLEI is. This crate adds the rules of GLEIF's vLEI
//! Ecosystem Governance Framework (EGF 4.0, 25 March 2026), and what a relying party asks on top.
//!
//! [`judge`] takes a credential, what the verifier holds, and a [`Policy`]. Its [`Verdict`] names
//! every rule, what it came to for each credential of the chain, the first that failed, and what
//! was not checked. The crate reads no clock, opens no connection and holds no list of trusted
//! identifiers: the caller names the root.

#![forbid(unsafe_code)]

mod judge;
mod kind;
mod lei;
mod policy;
mod rule;
mod verdict;

pub use judge::judge;
pub use kind::Kind;
pub use lei::is_lei;
pub use policy::{KeyRules, MaxAge, Policy, Root};
pub use rule::{Check, Outcome, Rule};
pub use verdict::{Facts, Link, Revocation, Verdict};

/// The README's examples, compiled and run with the crate's tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
