//! Key event logs, witness receipts, chained credentials and their
//! registries, after the KERI, CESR and ACDC specifications. The crate
//! validates what a caller hands it and holds no network code. See
//! `README.md` for what is built and what is left out.

pub mod acdc;
pub mod api;
pub mod bulk;
pub mod cesr;
#[cfg(feature = "x25519")]
pub mod cipher;
pub mod digest;
pub mod error;
pub mod event;
pub mod kel;
pub mod keys;
pub mod native;
pub mod path;
pub mod registry;
pub mod said;
pub mod salt;
pub mod schema;
pub mod seal;
pub mod stream;
pub mod tel;
pub mod threshold;
pub mod verify;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use error::{Error, Result};
