//! The relationships of an endpoint: which of its identifiers stands in what relation to
//! which identifier of another (the text, sections 3.4 to 3.6 and 7).
//!
//! A relationship is a pair of identifiers, ours and theirs. It is formed by an invite and,
//! for both directions, an accept; it is ended by a decline. [`Table`] keeps the pairs behind
//! [`Relationships`], makes each of those messages, and takes each message that arrives:
//!
//! | an arriving message | is taken when | and then |
//! |---|---|---|
//! | invite | no relationship stands, or our own invite waits and theirs has the lower digest | theirs waits for an answer |
//! | invite with a referral | the relationship it came over stands in both directions | the referral waits for an answer |
//! | accept | it names the digest of an invite of ours that still waits | the relationship stands in both directions |
//! | decline | it names a digest of the relationship, or of a referral of ours that waits | the relationship, or the referral, is removed |
//! | application | their invite was taken, answered or not | its bytes are given |
//! | generic control | their invite was taken, and it is sealed | its bytes are given |
//! | padding | always | it is discarded |
//! | nested | their invite was taken, answered or not | the inner message is given, for [`Table::receive_nested`] |
//! | routed | their invite was taken, and it did not come inside another message | the next hop and the inner message are given, for [`Table::forward`] |
//! | invite of a nested relationship | it came inside a relationship that stands in both directions | it waits for an answer |
//! | accept of a nested relationship | it came inside the relationship our nested invite went inside | the nested relationship stands in both directions, inside that one |
//!
//! Anything else is refused, and the table is left as it was. The text has an endpoint drop
//! such a message without an answer; the error names the reason, for the caller's own log.
//!
//! # What is this crate's own
//!
//! The text leaves these open, and another implementation may choose otherwise:
//!
//! - **An invite where a relationship already stands, or where their earlier invite waits, is
//!   ignored**, as the reference implementation does. In the text a replayed invite "can at
//!   most re-create the inbound half of a relationship", and no more is written of it. Taking
//!   it would let a replay of an old invite put its old digest in place of the one both
//!   sides hold.
//! - **A second invite of ours is not made while the first waits.** The first is taken back
//!   with a decline, so that the other side does not go on holding it.
//! - **A relationship message in the clear is refused**, but for the invite and the accept
//!   of a nested relationship inside a sealed nested message. The text has control messages
//!   encoded as ciphertext, and the invite of a nested relationship names no receiver.
//! - **A referral is taken only over a relationship that stands in both directions**, and a
//!   decline of it comes back over that relationship with the referral's digest.
//! - **An application message is made only once our own invite is out.** The text forbids
//!   starting with an application message, and does not name the side whose invite is first.
//!
//! # The long form of a `did:peer:4`
//!
//! A `did:peer:4` is resolved from its long form, which has its document in it, and is named
//! by its short form from then on. The text lets the other form appear "only where a VID is
//! introduced" (under "VID Syntax"), and the reference implementation writes the long form as the sender of
//! an invite, and of the accept of a referral. This crate reads the long form as the sender
//! of an invite or an accept that is sealed, and of no other message, and keeps the
//! relationship under the short form. It writes the long form where the caller gives the
//! sender's keys that form as their identifier.
//!
//! # Nested relationships and routes
//!
//! A [`Path`] is how the messages of a pair travel where they do not go straight from the
//! one identifier to the other: inside the messages of an outer relationship, or over a
//! route of intermediaries. These are this crate's own too:
//!
//! - **The relationship a message came inside is no evidence of its inner sender.** The inner
//!   sender is verified from its own keys. The text has the same of a neighbour relationship
//!   with an intermediary; a nested message from an endpoint looks no different.
//! - **Messages are taken [`MAX_DEPTH`] deep**, and a hop list has at most
//!   [`crate::MAX_HOPS`] identifiers.
//! - **A routed message is taken from a neighbour**, not from inside another message, and
//!   an intermediary passes the inner message on unread.
//! - **The invite of a nested relationship is declined over the outer relationship**, by its
//!   digest, as a referral is.
//! - **A path outlives its relationship**, so that the decline that answers the end of one
//!   still goes by it. A new invite between the pair replaces it.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::control::{self, digest_raw};
use crate::hop::{self, MAX_HOPS};
use crate::{err, Keys, Kind, Message, Receiver, Result, Sender, Suite, Vid};

/// The most messages one inside another that are taken: a nested message inside a nested
/// message, and so on. The text lets nesting go on "as required" and sets no limit; an
/// endpoint needs one. The deepest arrangement the text describes is two.
pub const MAX_DEPTH: usize = 4;

/// The sender's identifier, where a message does not introduce it: the long form of a
/// `did:peer:4` is written in the invite or the accept that introduces it and nowhere else.
fn own<'a>(sender: &'a Sender) -> Result<&'a Vid> {
    let vid = &sender.keys.vid;
    if control::named(vid)? != *vid {
        return err(
            "the long form of a did:peer:4 names the sender only in the invite or the accept that introduces it",
        );
    }
    Ok(vid)
}

/// How one of our identifiers stands to one of theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// We sent an invite with this digest, and no accept has come: messages go from us to
    /// them.
    Invited { digest: String },
    /// Their invite with this digest was taken, and we have not answered: messages come from
    /// them to us.
    Received { digest: String },
    /// An invite was accepted: messages go both ways. Both digests are kept, since a decline
    /// may name either.
    Both {
        digest: String,
        reply_digest: String,
    },
}

/// A referral or the invite of a nested relationship that waits for an answer, kept under
/// the digest of its invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    /// We introduced `new`, an identifier of ours, to `remote` over our relationship from
    /// `local`.
    Sent { local: Vid, remote: Vid, new: Vid },
    /// `remote` introduced an identifier of theirs to `local`, an identifier of ours.
    /// `reply_path` is the path their referral asks for the accept over, or empty.
    Received {
        local: Vid,
        remote: Vid,
        referral: control::Referral,
        reply_path: Vec<Vid>,
    },
    /// We sent the invite of a nested relationship from `new`, a new identifier of ours,
    /// inside the relationship of `local` and `remote`.
    NestedSent { local: Vid, remote: Vid, new: Vid },
    /// `new`, an identifier of theirs, invited a nested relationship inside the relationship
    /// of `local`, ours, and `remote`, theirs.
    NestedReceived { local: Vid, remote: Vid, new: Vid },
}

/// How the messages of a relationship travel, where they do not go straight from the one
/// identifier to the other.
///
/// A path is kept apart from the relationship, and outlives it: the decline that ends a
/// relationship still goes by it. A new invite between the pair replaces what an ended one
/// left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Path {
    /// The relationship is nested: its messages go, and come, inside messages of the
    /// relationship of `local`, ours, and `remote`, theirs, and nowhere else.
    Nested { local: Vid, remote: Vid },
    /// Our messages go over a route: sealed from `via`, the identifier of ours that the
    /// first intermediary knows, to `hops[0]`, that intermediary, with the rest of `hops` as
    /// the hop list. The last hop is the identifier by which the destination is known to
    /// the last intermediary. How their messages come is not written here.
    Routed { via: Vid, hops: Vec<Vid> },
    /// Their invite asked for answers over these hops, the end of the way back, and no
    /// route of ours is set yet: [`Table::set_route`] sets one, with hops of ours in front.
    Reply { hops: Vec<Vid> },
}

/// Where an endpoint keeps its relationships. A store that outlives the program implements
/// this; [`Memory`] is the one in memory.
pub trait Relationships {
    /// How `local`, ours, stands to `remote`, theirs. `None` where they are unrelated.
    fn state(&self, local: &Vid, remote: &Vid) -> Result<Option<State>>;
    /// Sets or, with `None`, removes the relationship of the pair.
    fn set_state(&mut self, local: &Vid, remote: &Vid, state: Option<State>) -> Result<()>;
    /// The referral, or the invite of a nested relationship, that waits under the digest of
    /// its invite.
    fn referral(&self, digest: &str) -> Result<Option<Pending>>;
    /// Sets or, with `None`, removes what waits under `digest`.
    fn set_referral(&mut self, digest: &str, pending: Option<Pending>) -> Result<()>;
    /// How the messages between `local`, ours, and `remote`, theirs, travel. `None` where
    /// they go straight from the one to the other.
    fn path(&self, local: &Vid, remote: &Vid) -> Result<Option<Path>>;
    /// Sets or, with `None`, removes the path of the pair.
    fn set_path(&mut self, local: &Vid, remote: &Vid, path: Option<Path>) -> Result<()>;
}

/// Relationships kept in memory, and gone with the program.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Memory {
    states: BTreeMap<(String, String), State>,
    referrals: BTreeMap<String, Pending>,
    paths: BTreeMap<(String, String), Path>,
}

impl Relationships for Memory {
    fn state(&self, local: &Vid, remote: &Vid) -> Result<Option<State>> {
        let pair = (local.as_str().to_string(), remote.as_str().to_string());
        Ok(self.states.get(&pair).cloned())
    }

    fn set_state(&mut self, local: &Vid, remote: &Vid, state: Option<State>) -> Result<()> {
        let pair = (local.as_str().to_string(), remote.as_str().to_string());
        match state {
            Some(state) => self.states.insert(pair, state),
            None => self.states.remove(&pair),
        };
        Ok(())
    }

    fn referral(&self, digest: &str) -> Result<Option<Pending>> {
        Ok(self.referrals.get(digest).cloned())
    }

    fn set_referral(&mut self, digest: &str, pending: Option<Pending>) -> Result<()> {
        match pending {
            Some(pending) => self.referrals.insert(digest.to_string(), pending),
            None => self.referrals.remove(digest),
        };
        Ok(())
    }

    fn path(&self, local: &Vid, remote: &Vid) -> Result<Option<Path>> {
        let pair = (local.as_str().to_string(), remote.as_str().to_string());
        Ok(self.paths.get(&pair).cloned())
    }

    fn set_path(&mut self, local: &Vid, remote: &Vid, path: Option<Path>) -> Result<()> {
        let pair = (local.as_str().to_string(), remote.as_str().to_string());
        match path {
            Some(path) => self.paths.insert(pair, path),
            None => self.paths.remove(&pair),
        };
        Ok(())
    }
}

/// The inner message of a nested message that was taken, with the relationship it came
/// inside. [`Table::receive_nested`] takes it. Only [`Table::receive`] and
/// [`Table::receive_nested`] make one, so that the relationship it names is the one it came
/// inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nested {
    local: Vid,
    remote: Vid,
    bytes: Vec<u8>,
    depth: usize,
}

impl Nested {
    /// The inner message, taken apart: whom it names as its sender and its receiver, for
    /// the caller to find their keys. Nothing in it is verified yet.
    pub fn message(&self) -> Result<Message> {
        Message::parse(&self.bytes)
    }

    /// The inner message in binary, as it arrived.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The relationship the message came inside: our identifier, and theirs.
    pub fn outer(&self) -> (&Vid, &Vid) {
        (&self.local, &self.remote)
    }
}

/// A routed message that an intermediary was given to send on. [`Table::forward`] makes the
/// message for the next hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// Where the message goes next: the first identifier of the hop list it came with.
    pub next: Vid,
    /// The rest of the hop list. Empty where `next` is the destination.
    pub hops: Vec<Vid>,
    /// The inner message in binary, as it came. It is not taken apart: the text has an
    /// intermediary not process the identifiers in it, and never keep them.
    pub bytes: Vec<u8>,
}

/// What a message that was taken is, and what it changed.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The application's bytes, from a sender whose invite was taken.
    Application(Zeroizing<Vec<u8>>),
    /// The bytes of a generic control message, from a sender whose invite was taken. The
    /// text defines no content for it, and the table reads none.
    Control(Zeroizing<Vec<u8>>),
    /// Their invite was taken and waits: [`Table::accept`] answers it, [`Table::decline`]
    /// declines it, and silence leaves messages coming one way. `reply_path` is the path they
    /// ask for the accept over, or empty: [`Table::set_route`] sets the way back.
    Invited {
        digest: String,
        reply_path: Vec<Vid>,
    },
    /// Their invite was verified and changes nothing: a relationship already stands, their
    /// earlier invite still waits, or it came at the same time as ours and ours has the
    /// lower digest.
    InviteIgnored { digest: String },
    /// They introduced another identifier of theirs over the relationship, and the referral
    /// waits: [`Table::accept_referral`] answers it once the caller has that identifier's
    /// keys. `reply_path` is the path they ask for the accept over, or empty.
    Referred {
        digest: String,
        new: Vid,
        reply_path: Vec<Vid>,
    },
    /// `new`, an identifier of theirs, invited a nested relationship inside the one the
    /// message came inside, and the invite waits: [`Table::accept_nested`] answers it from a
    /// new identifier of ours, and [`Table::decline_referral`] declines it.
    NestedInvited { digest: String, new: Vid },
    /// A nested message from a sender whose invite was taken: a whole message is inside it,
    /// which [`Table::receive_nested`] takes once the caller has its sender's keys.
    Nested(Nested),
    /// A routed message with hops left: this endpoint is an intermediary for it, and
    /// [`Table::forward`] makes the message for the next hop, if the caller sends it on.
    Forward(Forward),
    /// They accepted our invite: the relationship stands in both directions.
    Accepted {
        digest: String,
        reply_digest: String,
    },
    /// They declined or ended the relationship, or declined a referral, and it is removed.
    /// Where `answer` holds a digest the relationship stood in both directions, and the text
    /// has us answer with a decline of that digest: [`crate::decline`] makes it.
    Ended { answer: Option<String> },
    /// A padding message, which is discarded.
    Padding,
}

/// An endpoint's relationships, with the messages that form and end them.
#[derive(Debug, Default, Clone)]
pub struct Table<R: Relationships> {
    /// The store the relationships are kept in.
    pub records: R,
}

impl<R: Relationships> Table<R> {
    /// A table over `records`.
    pub fn new(records: R) -> Self {
        Self { records }
    }

    /// An invite from `sender` to `receiver`, which then waits for its accept.
    ///
    /// A `did:peer:4` that the receiver has not seen is introduced by its long form: the
    /// sender's keys then have that form as their identifier, the invite is written with it,
    /// and the relationship is kept under the short form, which every later message names.
    ///
    /// Refused where the relationship already stands, where their invite waits, which
    /// [`Table::accept`] answers, and where an invite of ours still waits. That one is taken
    /// back with [`Table::decline`] first, so that the other side does not go on holding it:
    /// it would ignore the new one.
    pub fn invite(
        &mut self,
        sender: &Sender,
        receiver: &Keys,
        nonce: &[u8; 16],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.invite_routed(sender, receiver, &[], nonce, pad, suite, once)
    }

    /// As [`Table::invite`], for an invite that goes over a route and asks for its accept
    /// over `reply_path`, as [`crate::invite_routed`] makes it. The result is the inner
    /// message: [`Table::route`] seals it to the first intermediary, once
    /// [`Table::set_route`] has set the way to `receiver`.
    // The arguments are those of `crate::invite_routed`, in its order.
    #[allow(clippy::too_many_arguments)]
    pub fn invite_routed(
        &mut self,
        sender: &Sender,
        receiver: &Keys,
        reply_path: &[Vid],
        nonce: &[u8; 16],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let local = &control::named(&sender.keys.vid)?;
        let remote = &receiver.vid;
        match self.records.state(local, remote)? {
            None => {}
            Some(State::Invited { .. }) => {
                return err(format!(
                "an invite of {local} to {remote} still waits: take it back with a decline first"
            ))
            }
            Some(State::Received { .. }) => {
                return err(format!(
                    "an invite of {remote} waits for {local}: accept or decline it"
                ))
            }
            Some(State::Both { .. }) => {
                return err(format!("{local} and {remote} already have a relationship"))
            }
        }
        let (message, digest) =
            control::invite_routed(sender, receiver, reply_path, nonce, pad, suite, once)?;
        // A route of ours to them stays. What an ended nested relationship left goes.
        if !matches!(
            self.records.path(local, remote)?,
            None | Some(Path::Routed { .. })
        ) {
            self.records.set_path(local, remote, None)?;
        }
        self.records
            .set_state(local, remote, Some(State::Invited { digest }))?;
        Ok(message)
    }

    /// An invite over the relationship of `sender` and `receiver` that introduces `new`,
    /// another identifier of ours. The referral then
    /// waits for an accept to `new` from an identifier of their choice.
    // The arguments are those of `crate::refer`, in its order.
    #[allow(clippy::too_many_arguments)]
    pub fn refer(
        &mut self,
        sender: &Sender,
        new: &control::Introduction,
        receiver: &Keys,
        nonce: &[u8; 16],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.refer_routed(sender, new, receiver, &[], nonce, pad, suite, once)
    }

    /// As [`Table::refer`], with a path that the accept of the referral is asked for over.
    // The arguments are those of `crate::refer_routed`, in its order.
    #[allow(clippy::too_many_arguments)]
    pub fn refer_routed(
        &mut self,
        sender: &Sender,
        new: &control::Introduction,
        receiver: &Keys,
        reply_path: &[Vid],
        nonce: &[u8; 16],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(sender)?, &receiver.vid);
        self.stands_both_ways(local, remote, "a referral goes over")?;
        let (message, digest) =
            control::refer_routed(sender, new, receiver, reply_path, nonce, pad, suite, once)?;
        let pending = Pending::Sent {
            local: local.clone(),
            remote: remote.clone(),
            new: new.signer.keys.vid.clone(),
        };
        self.records.set_referral(&digest, Some(pending))?;
        Ok(message)
    }

    /// The accept of the invite of `receiver` that waits for `sender`. The relationship then
    /// stands in both directions.
    pub fn accept(
        &mut self,
        sender: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let local = &control::named(&sender.keys.vid)?;
        let remote = &receiver.vid;
        let Some(State::Received { digest }) = self.records.state(local, remote)? else {
            return err(format!("no invite of {remote} waits for {local}"));
        };
        let (message, reply_digest) = control::accept(sender, receiver, &digest, pad, suite, once)?;
        let state = State::Both {
            digest,
            reply_digest,
        };
        self.records.set_state(local, remote, Some(state))?;
        Ok(message)
    }

    /// The accept of the referral that waits under `digest`, from `sender`, an identifier of
    /// our choice, to the identifier the referral introduced. `receiver` is that identifier's
    /// keys, as the caller resolved them from the referral: its signature over the referral
    /// is verified here, and the referral is refused if it does not hold.
    ///
    /// The new relationship then stands in both directions, beside the one the referral came
    /// over.
    pub fn accept_referral(
        &mut self,
        digest: &str,
        sender: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let Some(Pending::Received {
            local: over_local,
            remote: over_remote,
            referral,
            ..
        }) = self.records.referral(digest)?
        else {
            return err("no referral of theirs waits under that digest");
        };
        referral.verify(receiver)?;
        let local = &control::named(&sender.keys.vid)?;
        let remote = &receiver.vid;
        if self.records.state(local, remote)?.is_some() {
            return err(format!("{local} and {remote} already have a relationship"));
        }
        let (message, reply_digest) = control::accept(sender, receiver, digest, pad, suite, once)?;
        let state = State::Both {
            digest: digest.to_string(),
            reply_digest,
        };
        self.records.set_state(local, remote, Some(state))?;
        // Beside a nested relationship, the new one is nested inside the same outer one.
        let beside = match self.records.path(&over_local, &over_remote)? {
            Some(nested @ Path::Nested { .. }) => Some(nested),
            _ => None,
        };
        self.records.set_path(local, remote, beside)?;
        self.records.set_referral(digest, None)?;
        Ok(message)
    }

    /// A decline from `sender` to `receiver`, which removes what stands between them: it
    /// declines their invite, takes back ours, or ends the relationship. It names the digest
    /// of the invite.
    pub fn decline(
        &mut self,
        sender: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(sender)?, &receiver.vid);
        let digest = match self.records.state(local, remote)? {
            Some(State::Invited { digest })
            | Some(State::Received { digest })
            | Some(State::Both { digest, .. }) => digest,
            None => return err(format!("{local} and {remote} have no relationship")),
        };
        let message = control::decline(sender, receiver, &digest, pad, suite, once)?;
        self.records.set_state(local, remote, None)?;
        Ok(message)
    }

    /// A decline of the referral of theirs, or of their invite of a nested relationship, that
    /// waits under `digest`, sent back over the relationship it came over or inside, from
    /// `sender` to `receiver`. What waited is removed.
    pub fn decline_referral(
        &mut self,
        digest: &str,
        sender: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        match self.records.referral(digest)? {
            Some(Pending::Received { local, remote, .. })
            | Some(Pending::NestedReceived { local, remote, .. })
                if local == *own(sender)? && remote == receiver.vid => {}
            _ => return err("no referral of theirs waits under that digest for this pair"),
        }
        let message = control::decline(sender, receiver, digest, pad, suite, once)?;
        self.records.set_referral(digest, None)?;
        Ok(message)
    }

    /// A confidential application message from `sender` to `receiver`, as [`crate::seal`]
    /// makes it. Refused until our invite to them is out: the text does not let an endpoint
    /// start with an application message.
    pub fn seal(
        &self,
        sender: &Sender,
        receiver: &Keys,
        body: &[u8],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(sender)?, &receiver.vid);
        match self.records.state(local, remote)? {
            Some(State::Invited { .. }) | Some(State::Both { .. }) => {}
            _ => {
                return err(format!(
                    "{local} has not invited {remote}: a relationship starts with an invite"
                ))
            }
        }
        crate::seal(sender, receiver, body, pad, suite, once)
    }

    /// A generic control message from `sender` to `receiver`, as [`crate::seal_control`]
    /// makes it, under the rule of [`Table::seal`]: refused until our invite to them is out.
    pub fn seal_control(
        &self,
        sender: &Sender,
        receiver: &Keys,
        body: &[u8],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(sender)?, &receiver.vid);
        match self.records.state(local, remote)? {
            Some(State::Invited { .. }) | Some(State::Both { .. }) => {}
            _ => {
                return err(format!(
                    "{local} has not invited {remote}: a relationship starts with an invite"
                ))
            }
        }
        crate::seal_control(sender, receiver, body, pad, suite, once)
    }

    /// The invite of a nested relationship, inside the relationship of `outer` and
    /// `receiver`, which stands in both directions: a signed-only invite from `new`, a new
    /// identifier of ours, sealed inside a nested message from `outer`. It waits for an
    /// accept from a new identifier of theirs, which comes back the same way.
    ///
    /// A `did:peer:4` is introduced by its long form, as in [`Table::invite`]. Where the
    /// outer relationship is itself nested or goes over a route, [`Table::nest`] or
    /// [`Table::route`] takes the result on.
    // The arguments are those of `crate::invite_nested` and of `crate::nest`.
    #[allow(clippy::too_many_arguments)]
    pub fn invite_nested(
        &mut self,
        new: &Sender,
        outer: &Sender,
        receiver: &Keys,
        nonce: &[u8; 16],
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(outer)?, &receiver.vid);
        self.stands_both_ways(local, remote, "a nested relationship is formed inside")?;
        let (inner, digest) = control::invite_nested(new, nonce, 0, suite)?;
        let message = hop::nest(outer, receiver, &inner, pad, suite, once)?;
        let pending = Pending::NestedSent {
            local: local.clone(),
            remote: remote.clone(),
            new: control::named(&new.keys.vid)?,
        };
        self.records.set_referral(&digest, Some(pending))?;
        Ok(message)
    }

    /// The accept of their invite of a nested relationship that waits under `digest`: a
    /// signed-only accept from `new`, a new identifier of ours, to `their_new`, the
    /// identifier the invite introduced, sealed inside a nested message from `outer` to
    /// `receiver`, the relationship the invite came inside. The new relationship then stands
    /// in both directions, nested inside that one.
    // The arguments are those of `crate::accept_nested` and of `crate::nest`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_nested(
        &mut self,
        digest: &str,
        new: &Sender,
        their_new: &Vid,
        outer: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (local, remote) = (own(outer)?, &receiver.vid);
        match self.records.referral(digest)? {
            Some(Pending::NestedReceived {
                local: inside_local,
                remote: inside_remote,
                new: invited,
            }) if inside_local == *local && inside_remote == *remote && invited == *their_new => {}
            _ => {
                return err(
                    "no invite of a nested relationship waits under that digest for this pair and that identifier",
                )
            }
        }
        self.stands_both_ways(local, remote, "a nested relationship is formed inside")?;
        let ours = &control::named(&new.keys.vid)?;
        if self.records.state(ours, their_new)?.is_some() {
            return err(format!(
                "{ours} and {their_new} already have a relationship"
            ));
        }
        let (inner, reply_digest) = control::accept_nested(new, their_new, digest, 0, suite)?;
        let message = hop::nest(outer, receiver, &inner, pad, suite, once)?;
        let state = State::Both {
            digest: digest.to_string(),
            reply_digest,
        };
        self.records.set_state(ours, their_new, Some(state))?;
        let path = Path::Nested {
            local: local.clone(),
            remote: remote.clone(),
        };
        self.records.set_path(ours, their_new, Some(path))?;
        self.records.set_referral(digest, None)?;
        Ok(message)
    }

    /// A nested message around `inner`, a whole message of a nested relationship, sealed
    /// from `outer` to `receiver`. Refused unless the relationship `inner` names is nested
    /// inside that of `outer` and `receiver`: the text lets a nested relationship be used
    /// inside its outer one and nowhere else.
    pub fn nest(
        &self,
        inner: &[u8],
        outer: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let message = Message::parse(inner)?;
        let Some(theirs) = message.receiver() else {
            return err("the inner message names no receiver, so no relationship it could be of");
        };
        let ours = &control::named(message.sender())?;
        let (local, remote) = (own(outer)?, &receiver.vid);
        match self.records.path(ours, theirs)? {
            Some(Path::Nested {
                local: inside_local,
                remote: inside_remote,
            }) if inside_local == *local && inside_remote == *remote => {}
            _ => {
                return err(format!(
                    "{ours} and {theirs} have no relationship nested inside that of {local} and {remote}"
                ))
            }
        }
        self.sends(local, remote)?;
        hop::nest(outer, receiver, inner, pad, suite, once)
    }

    /// Sets the route by which messages from `local`, ours, go to `remote`: sealed from
    /// `via`, the identifier of ours that the first intermediary knows, to `hops[0]`, that
    /// intermediary, with the rest of `hops` as the hop list. The last of `hops` is the
    /// identifier by which the destination is known to the last intermediary, so a route
    /// has two identifiers or more.
    ///
    /// Where their invite asked for answers over a reply path
    /// ([`Event::Invited`]), `hops` is the first hop of our choice, any more of ours, and
    /// then that path: [`Table::set_route_back`] puts the two together.
    ///
    /// A route may come from outside the protocol, where nothing vouches for it. The table
    /// takes none that names an identifier twice, that names `local` or `via` as a hop, or
    /// that names `remote` anywhere but last: such a route goes in a circle or back to us.
    /// This is this crate's own rule. The text asks only that what came out of band is not
    /// taken for what it appears to be.
    pub fn set_route(&mut self, local: &Vid, remote: &Vid, via: &Vid, hops: &[Vid]) -> Result<()> {
        if hops.len() < 2 {
            return err(
                "a route is an intermediary and the identifier by which the destination is known to the last one: two identifiers or more",
            );
        }
        if hops.len() > MAX_HOPS + 1 {
            return err(format!(
                "a route has at most {MAX_HOPS} identifiers after the first intermediary"
            ));
        }
        for (at, hop) in hops.iter().enumerate() {
            if hops[..at].contains(hop) {
                return err(format!(
                    "a route names no identifier twice, and this one names {hop} twice"
                ));
            }
            if hop == local || hop == via {
                return err(format!(
                    "a route goes away from us, and this one names {hop}, which is ours"
                ));
            }
            if hop == remote && at + 1 != hops.len() {
                return err(format!(
                    "{remote} is the destination, and this route names it before its end"
                ));
            }
        }
        if let (Some(_), Some(Path::Nested { .. })) = (
            self.records.state(local, remote)?,
            self.records.path(local, remote)?,
        ) {
            return err(format!(
                "the relationship of {local} and {remote} is nested: its messages go inside its outer one"
            ));
        }
        self.sends(via, &hops[0])?;
        let path = Path::Routed {
            via: via.clone(),
            hops: hops.to_vec(),
        };
        self.records.set_path(local, remote, Some(path))
    }

    /// Sets the route from `local` to `remote` from the reply path of their invite, which
    /// the table has kept: `ours`, the first intermediary and any more hops of our choice,
    /// and then that path. The text has the one who answers put its own hops before the path
    /// the invite gave. The whole is held to the rules of [`Table::set_route`], and where it
    /// is refused the reply path stays kept.
    pub fn set_route_back(
        &mut self,
        local: &Vid,
        remote: &Vid,
        via: &Vid,
        ours: &[Vid],
    ) -> Result<()> {
        let Some(Path::Reply { hops }) = self.records.path(local, remote)? else {
            return err(format!(
                "no invite of {remote} to {local} gave a reply path that is still kept"
            ));
        };
        if ours.is_empty() {
            return err("the way back starts with an intermediary of ours, and none is given");
        }
        self.set_route(local, remote, via, &[ours, &hops[..]].concat())
    }

    /// Whether `local`, ours, may send to `remote`: our invite to them is out, answered or
    /// not. It is what [`Table::forward`] asks of the next hop. Where an intermediary has no
    /// such relationship and the next hop is public, the text has it resolve that identifier
    /// and form the relationship as any other is formed, with [`Table::invite`], and then
    /// send the message on.
    pub fn sends_to(&self, local: &Vid, remote: &Vid) -> Result<bool> {
        Ok(matches!(
            self.records.state(local, remote)?,
            Some(State::Invited { .. }) | Some(State::Both { .. })
        ))
    }

    /// A routed message around `inner`, a whole message for a destination that
    /// [`Table::set_route`] set a route to: sealed from `via` to `first`, the first
    /// intermediary, with the rest of the route as its hop list.
    pub fn route(
        &self,
        inner: &[u8],
        via: &Sender,
        first: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let message = Message::parse(inner)?;
        let Some(theirs) = message.receiver() else {
            return err("the inner message names no receiver, so no destination a route is set to");
        };
        let ours = &control::named(message.sender())?;
        let Some(Path::Routed { via: from, hops }) = self.records.path(ours, theirs)? else {
            return err(format!("no route is set from {ours} to {theirs}"));
        };
        if from != *own(via)? || hops[0] != first.vid {
            return err(format!(
                "the route from {ours} to {theirs} starts from {from} to {}",
                hops[0]
            ));
        }
        self.sends(&from, &first.vid)?;
        hop::route(via, first, &hops[1..], inner, pad, suite, once)
    }

    /// The message an intermediary sends on: what `forward` holds, sealed from `sender`, an
    /// identifier of ours, to `receiver`, the next hop, with the hops that are left. With
    /// none left it is a nested message to the destination.
    ///
    /// Refused unless `sender` has a relationship with the next hop that lets it send: the
    /// text has an intermediary treat a missing one as an error. Whether to send a message
    /// on at all is the caller's to decide before this, and the table keeps nothing of it.
    pub fn forward(
        &self,
        forward: &Forward,
        sender: &Sender,
        receiver: &Keys,
        pad: usize,
        suite: Suite,
        once: &[u8; 32],
    ) -> Result<Vec<u8>> {
        if receiver.vid != forward.next {
            return err(format!(
                "the message goes on to {}, and the keys are those of {}",
                forward.next, receiver.vid
            ));
        }
        self.sends(own(sender)?, &receiver.vid)?;
        hop::pass_on(
            sender,
            receiver,
            &forward.hops,
            &forward.bytes,
            pad,
            suite,
            once,
        )
    }

    /// Takes a message that arrived for `local`, one of our identifiers: verifies and opens it
    /// as [`Message::open`] does, with `sender` the keys of the sender the envelope names,
    /// and holds it to the table. An error is a message to drop, and it changes nothing.
    pub fn receive(&mut self, message: &Message, sender: &Keys, local: &Receiver) -> Result<Event> {
        let payload = message.open(sender, Some(local))?;
        self.take(payload, &local.keys.vid, None)
    }

    /// Takes the inner message of a nested message: verifies and opens it with `sender`, the
    /// keys of the sender its envelope names, and `local`, the identifier of ours it is to,
    /// and holds it to the table as [`Table::receive`] does. `local` is `None` for the
    /// invite of a nested relationship, which names no receiver.
    ///
    /// The sender is verified from nothing: its keys are the caller's to find, and the
    /// relationship the message came inside is no evidence of them. That one may be with an
    /// intermediary, which only passed the message on.
    pub fn receive_nested(
        &mut self,
        nested: &Nested,
        sender: &Keys,
        local: Option<&Receiver>,
    ) -> Result<Event> {
        let payload = nested.message()?.open_in(sender, local, true)?;
        let invites = payload.kind == Kind::Invite && payload.suite.is_none();
        match (local, &payload.receiver) {
            (_, None) if invites => self.take_nested_invite(payload, nested),
            (Some(local), _) => self.take(payload, &local.keys.vid, Some(nested)),
            (None, _) => err(
                "the inner message is taken with the keys of the identifier of ours it is to: only the invite of a nested relationship names none",
            ),
        }
    }

    /// Their invite of a nested relationship, inside the relationship `within` names.
    fn take_nested_invite(&mut self, payload: crate::Payload, within: &Nested) -> Result<Event> {
        let (local, remote) = within.outer();
        self.stands_both_ways(local, remote, "a nested relationship is formed inside")?;
        let invite = payload.invite()?;
        if invite.referral.is_some() || !invite.reply_path.is_empty() {
            return err("the invite of a nested relationship has no referral and no reply path");
        }
        let new = payload.sender.clone();
        let pending = Pending::NestedReceived {
            local: local.clone(),
            remote: remote.clone(),
            new: new.clone(),
        };
        self.records.set_referral(&invite.digest, Some(pending))?;
        Ok(Event::NestedInvited {
            digest: invite.digest,
            new,
        })
    }

    /// Holds a verified payload for `ours` to the table. `within` is the nested message it
    /// came inside, if any.
    fn take(
        &mut self,
        payload: crate::Payload,
        ours: &Vid,
        within: Option<&Nested>,
    ) -> Result<Event> {
        let theirs = &payload.sender;
        let state = self.records.state(ours, theirs)?;
        let inside = |local: &Vid, remote: &Vid| {
            within.is_some_and(|nested| nested.local == *local && nested.remote == *remote)
        };
        // A nested relationship is used inside its outer one and nowhere else.
        if let (Some(_), Some(Path::Nested { local, remote })) =
            (&state, self.records.path(ours, theirs)?)
        {
            if !inside(&local, &remote) {
                return err(format!(
                    "the relationship of {ours} and {theirs} is nested: its messages come inside those of {local} and {remote}"
                ));
            }
        }
        let clear = payload.suite.is_none();
        if clear {
            match payload.kind {
                Kind::Application => {}
                // The accept of a nested relationship: the outer cipher hid it.
                Kind::Accept if within.is_some() => {}
                Kind::Invite if within.is_some() => {
                    return err(
                        "an invite in the clear is that of a nested relationship, which names no receiver",
                    )
                }
                _ => {
                    return err(format!(
                        "a message of type {} comes sealed, and this one is in the clear",
                        payload.kind.code()
                    ))
                }
            }
        }
        let related = || match state {
            Some(State::Received { .. }) | Some(State::Both { .. }) => Ok(()),
            _ => err(format!(
                "{theirs} has no relationship to {ours}: no invite of theirs was taken"
            )),
        };
        match payload.kind {
            Kind::Application => {
                related()?;
                Ok(Event::Application(payload.application()?))
            }
            Kind::Padding => payload.padding().map(|()| Event::Padding),
            Kind::Invite => {
                let invite = payload.invite()?;
                let digest = invite.digest;
                let reply_path = invite.reply_path;
                if let Some(referral) = invite.referral {
                    self.stands_both_ways(ours, theirs, "a referral comes over")?;
                    let new = referral.identifier()?;
                    let pending = Pending::Received {
                        local: ours.clone(),
                        remote: theirs.clone(),
                        referral,
                        reply_path: reply_path.clone(),
                    };
                    self.records.set_referral(&digest, Some(pending))?;
                    return Ok(Event::Referred {
                        digest,
                        new,
                        reply_path,
                    });
                }
                let taken = match state {
                    None => true,
                    // Both invited at once: the invite with the lower digest is kept.
                    Some(State::Invited { digest: our_own }) => {
                        digest_raw(&digest)?.as_slice() < digest_raw(&our_own)?.as_slice()
                    }
                    Some(State::Received { .. }) | Some(State::Both { .. }) => false,
                };
                if !taken {
                    return Ok(Event::InviteIgnored { digest });
                }
                let state = State::Received {
                    digest: digest.clone(),
                };
                self.records.set_state(ours, theirs, Some(state))?;
                // The path they ask for answers over is kept until a route of ours is set.
                // Without one, a route of ours to them stays, and what an ended nested
                // relationship left goes.
                let path = match self.records.path(ours, theirs)? {
                    _ if !reply_path.is_empty() => Some(Path::Reply {
                        hops: reply_path.clone(),
                    }),
                    Some(routed @ Path::Routed { .. }) => Some(routed),
                    _ => None,
                };
                self.records.set_path(ours, theirs, path)?;
                Ok(Event::Invited { digest, reply_path })
            }
            Kind::Accept => {
                let accept = payload.accept()?;
                if payload.receiver.is_none() {
                    return err("an accept names its receiver");
                }
                let both = State::Both {
                    digest: accept.digest.clone(),
                    reply_digest: accept.reply_digest.clone(),
                };
                let unanswered = "the accept answers no invite of ours that waits";
                let pending = match &state {
                    Some(State::Invited { digest }) if *digest == accept.digest => None,
                    None => self.records.referral(&accept.digest)?,
                    _ => return err(unanswered),
                };
                let mut path = None;
                match pending.clone() {
                    None if state.is_some() => {}
                    // An accept of a referral comes from an identifier we have not seen, to
                    // the one we introduced. Beside a nested relationship, the new one is
                    // nested inside the same outer one, and its accept comes inside that.
                    Some(Pending::Sent { local, remote, new }) if new == *ours => {
                        if let Some(Path::Nested { local, remote }) =
                            self.records.path(&local, &remote)?
                        {
                            if !inside(&local, &remote) {
                                return err(format!(
                                    "the referral went over a nested relationship: its accept comes inside the relationship of {local} and {remote}"
                                ));
                            }
                            path = Some(Path::Nested { local, remote });
                        }
                    }
                    // The accept of a nested relationship comes inside the relationship the
                    // invite went inside.
                    Some(Pending::NestedSent { local, remote, new }) if new == *ours => {
                        if !inside(&local, &remote) {
                            return err(format!(
                                "the accept of a nested relationship comes inside the relationship of {local} and {remote}"
                            ));
                        }
                        path = Some(Path::Nested { local, remote });
                    }
                    _ => return err(unanswered),
                }
                if clear && !matches!(pending, Some(Pending::NestedSent { .. })) {
                    return err(
                        "an accept in the clear answers the invite of a nested relationship, and this one answers another",
                    );
                }
                if pending.is_some() {
                    self.records.set_referral(&accept.digest, None)?;
                }
                self.records.set_state(ours, theirs, Some(both))?;
                if path.is_some() {
                    self.records.set_path(ours, theirs, path)?;
                }
                Ok(Event::Accepted {
                    digest: accept.digest,
                    reply_digest: accept.reply_digest,
                })
            }
            Kind::Decline => {
                let named = payload.decline()?.digest;
                let answer = match state {
                    Some(State::Both {
                        digest,
                        reply_digest,
                    }) if named == digest || named == reply_digest => Some(digest),
                    Some(State::Invited { digest }) | Some(State::Received { digest })
                        if named == digest =>
                    {
                        None
                    }
                    _ => {
                        // A decline of a referral of ours, or of our invite of a nested
                        // relationship, comes back over the relationship it went over or
                        // inside, which stays.
                        return match self.records.referral(&named)? {
                            Some(Pending::Sent { local, remote, .. })
                            | Some(Pending::NestedSent { local, remote, .. })
                                if local == *ours && remote == *theirs =>
                            {
                                self.records.set_referral(&named, None)?;
                                Ok(Event::Ended { answer: None })
                            }
                            _ => {
                                err("the decline names no digest of a relationship with its sender")
                            }
                        };
                    }
                };
                // The path stays: the decline that answers this one still goes by it.
                self.records.set_state(ours, theirs, None)?;
                Ok(Event::Ended { answer })
            }
            Kind::Hop => {
                related()?;
                let hop = payload.hop()?;
                match hop.hops.split_first() {
                    None => {
                        let depth = within.map_or(1, |nested| nested.depth + 1);
                        if depth > MAX_DEPTH {
                            return err(format!(
                                "messages are taken at most {MAX_DEPTH} deep, one inside another"
                            ));
                        }
                        Ok(Event::Nested(Nested {
                            local: ours.clone(),
                            remote: theirs.clone(),
                            bytes: hop.bytes,
                            depth,
                        }))
                    }
                    Some(_) if within.is_some() => err(
                        "a routed message comes from a neighbour, and this one came inside another message",
                    ),
                    Some((next, rest)) => Ok(Event::Forward(Forward {
                        next: next.clone(),
                        hops: rest.to_vec(),
                        bytes: hop.bytes,
                    })),
                }
            }
            Kind::Control => {
                related()?;
                Ok(Event::Control(payload.control()?))
            }
        }
    }

    /// Refuses unless `local`, ours, may send to `remote`: our invite is out, or the
    /// relationship stands in both directions.
    fn sends(&self, local: &Vid, remote: &Vid) -> Result<()> {
        match self.records.state(local, remote)? {
            Some(State::Invited { .. }) | Some(State::Both { .. }) => Ok(()),
            _ => err(format!(
                "{local} has not invited {remote}: a relationship starts with an invite"
            )),
        }
    }

    fn stands_both_ways(&self, local: &Vid, remote: &Vid, what: &str) -> Result<()> {
        match self.records.state(local, remote)? {
            Some(State::Both { .. }) => Ok(()),
            _ => err(format!(
                "{what} a relationship that stands in both directions, and {local} and {remote} have none"
            )),
        }
    }
}
