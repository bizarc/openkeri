//! Key event logs, witness receipts, chained credentials and their
//! registries, after the KERI, CESR and ACDC specifications. The crate
//! validates what a caller hands it and holds no network code. See
//! `README.md` for what is built and what is left out.

#![forbid(unsafe_code)]

pub mod acdc;
pub mod api;
pub mod bada;
pub mod bulk;
pub mod cesr;
#[cfg(feature = "x25519")]
pub mod cipher;
#[cfg(feature = "codes")]
pub mod codes;
pub mod delegation;
pub mod digest;
pub mod endpoint;
pub mod error;
pub mod event;
pub mod group;
pub mod http;
pub mod ipex;
pub mod keep;
pub mod kel;
pub mod keys;
pub mod ledger;
pub mod mailbox;
pub mod merkle;
pub mod namespace;
pub mod native;
pub mod notice;
pub mod observer;
pub mod path;
pub mod registrar;
pub mod registry;
pub mod routed;
pub mod said;
pub mod salt;
pub mod schema;
pub mod seal;
pub mod store;
pub mod stream;
pub mod tel;
pub mod threshold;
mod tree;
pub mod tsn;
pub mod verify;
#[cfg(feature = "wasm")]
pub mod wasm;
pub mod watch;
pub mod wipe;
pub mod witness;

pub use error::{Error, Result};

/// The README's examples, compiled and run with the crate's tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

/// A whole number written in decimal digits alone, as KERI's interfaces write one: no sign,
/// space or other mark, which `str::parse` would also take. Nothing where `text` is not one, or
/// is too large for `T`.
pub(crate) fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}
