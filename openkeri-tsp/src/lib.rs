//! Messages of the Trust Spanning Protocol between identifiers: made and opened.
//!
//! The protocol (Trust over IP, Release 1.0; "the text" below) gives a message three parts,
//! each written in CESR: an envelope that names the sender and the receiver, a payload that is
//! either sealed to the receiver or left in the clear, and the sender's signature over both.
//! It asks of an identifier only its keys, so any identifier can use it. This crate reads two
//! kinds: a KERI identifier, with as many signing keys and the threshold its log gives it
//! ([`keri`]), and a `did:peer:4`, whose document is in the identifier itself ([`peer`]).
//!
//! Two stages are built:
//!
//! - **Direct messages**, from one identifier straight to another. [`seal`] makes a
//!   confidential message, [`sign`] a signed-only one, and [`Message`] reads either, under
//!   either cipher: HPKE in base mode and the sealed box.
//! - **Relationships.** [`invite`], [`accept`] and [`decline`] make the messages that form
//!   and end a relationship, [`refer`] the invite that introduces a second identifier over a
//!   relationship, and [`padding`] a message of padding alone. [`Table`] keeps an endpoint's
//!   relationships and holds each arriving message to them: an application message is taken
//!   only from a sender whose invite was taken.
//!
//! # What is not built
//!
//! - **No nested or routed messages**, no generic control message and no transport. A message
//!   of one of those types is read as far as its signature, its cipher and its sender field,
//!   and its type is named. An invite that asks for its accept over a route is read and not
//!   taken.
//! - **Ed25519 and X25519 only.** The text also requires ML-DSA-65 signatures and the
//!   MLKEM768-X25519 key encapsulation. Neither is built, and an identifier with such a key is
//!   refused.
//!
//! # What is this crate's own
//!
//! Where the text is silent, this crate chooses, and each choice is marked where it is made:
//! which key of a KERI identifier a message is encrypted to and how such an identifier is
//! written ([`keri`]), a `did:peer:4` with several keys ([`peer`]), the sender field of a
//! signed-only payload ([`Message::open`]), and what a table does with an invite it already
//! has an answer to ([`Table`]).

#![forbid(unsafe_code)]

mod control;
mod hop;
pub mod keri;
mod message;
pub mod peer;
mod relationship;
mod vid;

pub use control::{
    accept, accept_nested, decline, invite, invite_nested, invite_routed, padding, refer,
    refer_routed, Accept, Decline, Introduction, Invite, Referral,
};
pub use hop::{nest, route, Hop, MAX_HOPS};
pub use message::{seal, sign, Kind, Message, Payload, Receiver, Sender, Suite};
pub use openkeri::{Error, Result};
pub use relationship::{
    Event, Forward, Memory, Nested, Path, Pending, Relationships, State, Table, MAX_DEPTH,
};
pub use vid::{Keys, Vid};

pub(crate) fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Error(message.into()))
}

/// The examples of the guide, built and run as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Guide;
