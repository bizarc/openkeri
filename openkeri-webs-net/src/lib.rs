//! The `did:webs` DID method over the web. The sibling crate [`openkeri_webs`] resolves an
//! identifier from the bytes of its two files and opens no connection. This crate fetches
//! the files and serves them:
//!
//! - [`Resolver`] fetches `did.json` and `keri.cesr` of an identifier over HTTPS and resolves
//!   it with them.
//! - [`Site`] holds the two files of each identifier a controller publishes and answers the
//!   requests for them. [`serve`] puts it behind a listener, over HTTPS.
//!
//! Every request is over HTTPS, since the method has no other URL for a file. A redirect is
//! followed only from one location of an identifier to another location of it.
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod resolver;
mod site;

pub use openkeri_net::rustls;
pub use resolver::Resolver;
pub use site::{serve, Site, DOCUMENT_TYPE};
