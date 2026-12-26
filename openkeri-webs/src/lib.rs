//! The `did:webs` DID method: a `did:webs` identifier read and written, and its DID document
//! derived from a KERI event log that [`openkeri`] has verified.
//!
//! The method publishes two files on a web server, `did.json` and `keri.cesr`, and a resolver
//! takes neither on trust: it verifies the stream, derives the document from it, and accepts
//! `did.json` only where the two are equal. This crate follows the specification of the Trust
//! over IP Foundation at its draft v0.10.3 (commit `2d84ef2b` of 11 August 2026).
//!
//! - [`Did`] and [`Asked`] read an identifier, alone or with the parameters of a resolver.
//! - [`document`] derives the document and its metadata from what a caller holds.
//! - [`to_web`] and [`to_webs`] are the two transformations between the published `did:web`
//!   document and the `did:webs` one.
//! - [`aliases`] makes and reads the designated aliases credential.
//! - [`publish`] gives the two files of an identifier from what its controller holds, and
//!   [`resolve`] follows the specification's procedure over the bytes of the two files.
//!
//! The crate opens no connection and reads no clock.

#![forbid(unsafe_code)]

pub mod aliases;
mod did;
mod document;
mod key;
mod resolve;
pub mod stream;
mod transform;

pub use did::{sn_text, Asked, Did, KeyFormat};
pub use document::{delegator_oobi, document, verification_methods, Derived, Held, Metadata};
pub use openkeri::{Error, Result};
pub use resolve::{publish, resolve, resolve_with, Elsewhere, Fault, Published, Resolution};
pub use stream::Controller;
pub use transform::{to_web, to_webs};

pub(crate) fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Error(message.into()))
}

/// The README's examples, compiled and run with the crate's tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
