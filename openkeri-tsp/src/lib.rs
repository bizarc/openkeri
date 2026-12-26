//! Messages of the Trust Spanning Protocol between identifiers: made and opened, alone,
//! nested and routed.
//!
//! The protocol (Trust over IP, Release 1.0; "the text" below) gives a message three parts,
//! each written in CESR: an envelope that names the sender and the receiver, a payload that is
//! either sealed to the receiver or left in the clear, and the sender's signature over both.
//! It asks of an identifier only its keys, so any identifier can use it. This crate reads two
//! kinds: a KERI identifier, with as many signing keys and the threshold its log gives it
//! ([`keri`]), and a `did:peer:4`, whose document is in the identifier itself ([`peer`]).
//!
//! Three stages are built:
//!
//! - **Direct messages**, from one identifier straight to another. [`seal`] makes a
//!   confidential message, [`sign`] a signed-only one, and [`Message`] reads either, under
//!   either cipher: HPKE in base mode and the sealed box.
//! - **Relationships.** [`invite`], [`accept`] and [`decline`] make the messages that form
//!   and end a relationship, [`refer`] the invite that introduces a second identifier over a
//!   relationship, and [`padding`] a message of padding alone. [`Table`] keeps an endpoint's
//!   relationships and holds each arriving message to them: an application message is taken
//!   only from a sender whose invite was taken. [`seal_control`] makes a generic control
//!   message, whose bytes the table gives and does not read.
//! - **Nested and routed messages.** [`nest`] seals a whole message inside another, and
//!   [`route`] does so with the rest of a path through intermediaries. [`Table`] forms a
//!   relationship nested inside another, keeps the route to a destination, takes the inner
//!   message of what arrives, and makes the message an intermediary sends on.
//!
//! # What is not built
//!
//! - **No transport.** A message is bytes here. The sibling crate `openkeri-tsp-net` sends
//!   and receives them.
//! - **No discovery of a route.** A route is given by the caller, or made from the reply
//!   path of an invite. The text leaves discovery out of its scope.
//! - **Ed25519 and X25519 only, in an ordinary build.** The text also requires ML-DSA-65
//!   signatures and the MLKEM768-X25519 key encapsulation. Both are an experiment: the module
//!   `pq`, which exists only in a build given the feature `pq` and `--cfg openkeri_unstable`.
//!   In every other build an identifier with such a key is refused.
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
#[cfg(all(openkeri_unstable, feature = "pq"))]
pub mod pq;
mod relationship;
mod vid;

pub use control::{
    accept, accept_nested, decline, invite, invite_nested, invite_routed, padding, refer,
    refer_routed, Accept, Decline, Introduction, Invite, Referral,
};
pub use hop::{nest, route, Hop, MAX_HOPS};
pub use message::{seal, seal_control, sign, Kind, Message, Payload, Receiver, Sender, Suite};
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
