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
//! | padding | always | it is discarded |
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
//! - **A relationship message in the clear is refused.** The text has control messages
//!   encoded as ciphertext. A signed-only one is for a nested message, which is not built.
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
//! Not built: an invite that asks for its accept over a route, and relationships formed
//! inside a nested message. Both need nested and routed messages.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::control::{self, digest_raw};
use crate::{err, Keys, Kind, Message, Receiver, Result, Sender, Suite, Vid};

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

/// A referral that waits for an answer, kept under the digest of its invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    /// We introduced `new`, an identifier of ours, to `remote` over our relationship from
    /// `local`.
    Sent { local: Vid, remote: Vid, new: Vid },
    /// `remote` introduced an identifier of theirs to `local`, an identifier of ours.
    Received {
        local: Vid,
        remote: Vid,
        referral: control::Referral,
    },
}

/// Where an endpoint keeps its relationships. A store that outlives the program implements
/// this; [`Memory`] is the one in memory.
pub trait Relationships {
    /// How `local`, ours, stands to `remote`, theirs. `None` where they are unrelated.
    fn state(&self, local: &Vid, remote: &Vid) -> Result<Option<State>>;
    /// Sets or, with `None`, removes the relationship of the pair.
    fn set_state(&mut self, local: &Vid, remote: &Vid, state: Option<State>) -> Result<()>;
    /// The referral that waits under the digest of its invite.
    fn referral(&self, digest: &str) -> Result<Option<Pending>>;
    /// Sets or, with `None`, removes the referral under `digest`.
    fn set_referral(&mut self, digest: &str, pending: Option<Pending>) -> Result<()>;
}

/// Relationships kept in memory, and gone with the program.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Memory {
    states: BTreeMap<(String, String), State>,
    referrals: BTreeMap<String, Pending>,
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
}

/// What a message that was taken is, and what it changed.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The application's bytes, from a sender whose invite was taken.
    Application(Zeroizing<Vec<u8>>),
    /// Their invite was taken and waits: [`Table::accept`] answers it, [`Table::decline`]
    /// declines it, and silence leaves messages coming one way.
    Invited { digest: String },
    /// Their invite was verified and changes nothing: a relationship already stands, their
    /// earlier invite still waits, or it came at the same time as ours and ours has the
    /// lower digest.
    InviteIgnored { digest: String },
    /// They introduced another identifier of theirs over the relationship, and the referral
    /// waits: [`Table::accept_referral`] answers it once the caller has that identifier's
    /// keys.
    Referred { digest: String, new: Vid },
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
        let (message, digest) = control::invite(sender, receiver, nonce, pad, suite, once)?;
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
        let (local, remote) = (own(sender)?, &receiver.vid);
        self.stands_both_ways(local, remote, "a referral goes over")?;
        let (message, digest) = control::refer(sender, new, receiver, nonce, pad, suite, once)?;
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
        let Some(Pending::Received { referral, .. }) = self.records.referral(digest)? else {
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

    /// A decline of the referral of theirs that waits under `digest`, sent back over the
    /// relationship it came over, from `sender` to `receiver`. The referral is removed.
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

    /// Takes a message that arrived for `local`, one of our identifiers: verifies and opens it
    /// as [`Message::open`] does, with `sender` the keys of the sender the envelope names,
    /// and holds it to the table. An error is a message to drop, and it changes nothing.
    pub fn receive(&mut self, message: &Message, sender: &Keys, local: &Receiver) -> Result<Event> {
        let payload = message.open(sender, Some(local))?;
        let (ours, theirs) = (&local.keys.vid, &payload.sender);
        let state = self.records.state(ours, theirs)?;
        if payload.suite.is_none() && payload.kind != Kind::Application {
            return err(format!(
                "a message of type {} comes sealed, and this one is in the clear",
                payload.kind.code()
            ));
        }
        match payload.kind {
            Kind::Application => match state {
                Some(State::Received { .. }) | Some(State::Both { .. }) => {
                    Ok(Event::Application(payload.application()?))
                }
                _ => err(format!(
                    "{theirs} has no relationship to {ours}: no invite of theirs was taken"
                )),
            },
            Kind::Padding => payload.padding().map(|()| Event::Padding),
            Kind::Invite => {
                let invite = payload.invite()?;
                if !invite.reply_path.is_empty() {
                    return err("the invite asks for its accept over a route, which is not built");
                }
                let digest = invite.digest;
                if let Some(referral) = invite.referral {
                    self.stands_both_ways(ours, theirs, "a referral comes over")?;
                    let new = referral.identifier()?;
                    let pending = Pending::Received {
                        local: ours.clone(),
                        remote: theirs.clone(),
                        referral,
                    };
                    self.records.set_referral(&digest, Some(pending))?;
                    return Ok(Event::Referred { digest, new });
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
                Ok(Event::Invited { digest })
            }
            Kind::Accept => {
                let accept = payload.accept()?;
                let both = State::Both {
                    digest: accept.digest.clone(),
                    reply_digest: accept.reply_digest.clone(),
                };
                match state {
                    Some(State::Invited { digest }) if digest == accept.digest => {}
                    // An accept of a referral comes from an identifier we have not seen, to
                    // the one we introduced.
                    None => match self.records.referral(&accept.digest)? {
                        Some(Pending::Sent { new, .. }) if new == *ours => {
                            self.records.set_referral(&accept.digest, None)?;
                        }
                        _ => return err("the accept answers no invite of ours that waits"),
                    },
                    _ => return err("the accept answers no invite of ours that waits"),
                }
                self.records.set_state(ours, theirs, Some(both))?;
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
                        // A decline of a referral of ours comes back over the relationship
                        // the referral went over, which stays.
                        return match self.records.referral(&named)? {
                            Some(Pending::Sent { local, remote, .. })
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
                self.records.set_state(ours, theirs, None)?;
                Ok(Event::Ended { answer })
            }
            Kind::Control | Kind::Hop => err(format!(
                "a payload of type {} is not built",
                payload.kind.code()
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
