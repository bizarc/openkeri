//! The messages that form and end a relationship, and the padding message (the text,
//! sections 7 and 9.4).
//!
//! Each is a payload of its own type, with these fields after the type and the sender field:
//!
//! | message | type | fields |
//! |---|---|---|
//! | invite | `XRFI` | digest, nonce, reply path, referral, padding |
//! | accept | `XRFA` | digest of the invite, reply digest, padding |
//! | decline or cancel | `XRFD` | digest, padding |
//! | padding | `XPAD` | nonce, padding |
//!
//! **The digest** of an invite, and the reply digest of an accept, is of the message that
//! holds it: of the binary form of the version, the two identifiers, the type, the sender
//! field and the fields up to the padding, with the digest's own place filled with the byte
//! `0x23`. The padding is left out, and so is the signature of a referral. A digest that does
//! not verify is refused where the payload is read.
//!
//! **A referral** is an invite sent over a relationship that stands, to start another between
//! new identifiers. It names the sender's new identifier, with that identifier's own
//! signature over the type, the sender field, the digest, the nonce, the reply path and the
//! new identifier.
//!
//! **This crate's own:** the text lets the digest's code name its function, SHA2-256 (`I`) or
//! Blake2b-256 (`F`), and is silent on which a sender takes. A message made here has SHA2-256
//! under HPKE and Blake2b-256 under the sealed box, as the reference implementation does.
//! Either is read under either cipher.
//!
//! Not built: a reply path with identifiers in it, which asks for the accept to come over a
//! route. Such an invite is read, and none is made.

use openkeri::cesr::{self, Primitive};
use openkeri::digest;
use zeroize::Zeroizing;

use crate::message::{
    bytes_field, field, group, head_text, list_field, payload_group, seal_payload, sign_payload,
    signatures_of, signatures_text, verified, vid_field, vid_text,
};
use crate::{err, Keys, Kind, Payload, Result, Sender, Suite, Vid};

/// The nonce of an invite or of a padding message: 128 bits under this code.
const NONCE: &str = "0A";
/// The byte that fills a digest's own place while the digest is made, and how many: the code
/// and 32 bytes.
const DUMMY: [u8; 33] = [0x23; 33];

/// The code of the digest a message under `suite` gets.
fn digest_code(suite: Suite) -> &'static str {
    match suite {
        Suite::Hpke => "I",
        Suite::SealedBox => "F",
    }
}

/// An empty list: no reply path, or no referral.
fn empty() -> Result<String> {
    cesr::counter('J', 0)
}

fn nonce_text(nonce: &[u8; 16]) -> Result<String> {
    cesr::encode(NONCE, nonce)
}

/// The digest of `code` over the binary form of `before`, the dummy, and the binary form of
/// `after`.
fn digest_over(code: &str, before: &str, after: &str) -> Result<String> {
    let mut input = cesr::to_binary(before)?;
    input.extend(DUMMY);
    input.extend(cesr::to_binary(after)?);
    digest::digest(code, &input)
}

/// A relationship forming invite from `sender` to `receiver`, and its digest: what an accept
/// must name, and what either side may use to name the relationship.
///
/// `nonce` is 16 bytes from a secure random source, new for each invite, so that two invites
/// between the same identifiers have different digests. `pad`, `suite` and `once` are as in
/// [`crate::seal`].
pub fn invite(
    sender: &Sender,
    receiver: &Keys,
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    make_invite(sender, None, receiver, &[], nonce, pad, suite, once)
}

/// The identifier a message names, for an identifier as a referral writes it: the short form
/// of a `did:peer:4` in its long form, and otherwise the identifier itself.
pub(crate) fn named(written: &Vid) -> Result<Vid> {
    if written.as_str().starts_with("did:peer:4") {
        return crate::peer::short_form(written.as_str());
    }
    Ok(written.clone())
}

/// The identifier a referral introduces, as the one who introduces it has it.
pub struct Introduction<'a> {
    /// The new identifier's keys, and the signers that sign the referral for it.
    pub signer: &'a Sender<'a>,
    /// The new identifier in the form the receiver can resolve: the long form of a
    /// `did:peer:4`, whose document is in it, and for any other kind the identifier itself.
    pub written: &'a Vid,
}

/// An invite sent over the relationship between `sender` and `receiver` that introduces
/// `new`, another identifier of the sender's: a referral, by which a second relationship is
/// formed in parallel to the first. `new` signs the invite too, with its own keys.
///
/// The receiver answers with an accept from an identifier of its choice to the new one.
pub fn refer(
    sender: &Sender,
    new: &Introduction,
    receiver: &Keys,
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    introduces(new)?;
    make_invite(sender, Some(new), receiver, &[], nonce, pad, suite, once)
}

/// Refuses an introduction whose signers are not those of the identifier it introduces.
fn introduces(new: &Introduction) -> Result<()> {
    if named(new.written)? != new.signer.keys.vid {
        return err(format!(
            "the referral would introduce {}, and the signers are those of {}",
            new.written, new.signer.keys.vid
        ));
    }
    Ok(())
}

// The arguments are an invite's fields.
#[allow(clippy::too_many_arguments)]
fn make_invite(
    sender: &Sender,
    new: Option<&Introduction>,
    receiver: &Keys,
    reply_path: &[Vid],
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    let (payload, digest) = invite_payload(
        sender,
        new,
        Some(&receiver.vid),
        reply_path,
        nonce,
        pad,
        suite,
    )?;
    Ok((
        seal_payload(sender, receiver, &payload, suite, once)?,
        digest,
    ))
}

/// The payload of an invite and its digest. `suite` chooses the digest: SHA2-256 beside
/// HPKE, Blake2b-256 beside the sealed box.
fn invite_payload(
    sender: &Sender,
    new: Option<&Introduction>,
    receiver: Option<&Vid>,
    reply_path: &[Vid],
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
) -> Result<(Zeroizing<String>, String)> {
    let head = head_text(&sender.keys.vid, receiver)?;
    let start = [
        Kind::Invite.code().as_str(),
        vid_text(Some(&sender.keys.vid))?.as_str(),
    ]
    .concat();
    let nonce = nonce_text(nonce)?;
    let path = crate::hop::hops_text(reply_path)?;
    let new_vid = match new {
        Some(new) => Some(vid_text(Some(new.written))?),
        None => None,
    };
    // The digest covers the new identifier alone, or the empty list where there is none.
    let named = new_vid.as_ref().map_or(empty()?, |vid| vid.to_string());
    let digest = digest_over(
        digest_code(suite),
        &[head.as_str(), start.as_str()].concat(),
        &[nonce.as_str(), path.as_str(), named.as_str()].concat(),
    )?;
    let referral = match (new, &new_vid) {
        (Some(new), Some(vid)) => {
            let signed = cesr::to_binary(
                &[
                    start.as_str(),
                    digest.as_str(),
                    nonce.as_str(),
                    path.as_str(),
                    vid.as_str(),
                ]
                .concat(),
            )?;
            let signatures = signatures_text(new.signer, &new.signer.indices()?, &signed)?;
            group('J', &[vid.as_str(), signatures.as_str()].concat())?.to_string()
        }
        _ => empty()?,
    };
    let fields = [
        digest.as_str(),
        nonce.as_str(),
        path.as_str(),
        referral.as_str(),
        field('B', &vec![0; pad])?.as_str(),
    ]
    .concat();
    let payload = payload_group(Kind::Invite, Some(&sender.keys.vid), &fields)?;
    Ok((payload, digest))
}

/// An invite from `sender` to `receiver` that goes over a route, and asks for its accept
/// over `reply_path`: the end of the way back, whose last identifier is the one by which the
/// sender is known to its own intermediary. The receiver may put hops of its own in front.
///
/// This is the inner message. [`crate::route`] seals it to the first intermediary.
pub fn invite_routed(
    sender: &Sender,
    receiver: &Keys,
    reply_path: &[Vid],
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    make_invite(sender, None, receiver, reply_path, nonce, pad, suite, once)
}

/// As [`refer`], with a reply path as in [`invite_routed`] for the accept of the referral.
// The arguments are those of `refer`, and the path.
#[allow(clippy::too_many_arguments)]
pub fn refer_routed(
    sender: &Sender,
    new: &Introduction,
    receiver: &Keys,
    reply_path: &[Vid],
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    introduces(new)?;
    make_invite(
        sender,
        Some(new),
        receiver,
        reply_path,
        nonce,
        pad,
        suite,
        once,
    )
}

/// The invite of a nested relationship, and its digest: a signed-only message from `sender`,
/// a new identifier of ours, that names no receiver. It is the inner message of a nested
/// message over the relationship the new one is formed inside, which [`crate::nest`] makes:
/// that outer cipher is all that hides it. `suite` is the outer message's, and chooses the
/// digest.
///
/// A `did:peer:4` the receiver has not seen is written in its long form, as in [`invite`].
pub fn invite_nested(
    sender: &Sender,
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
) -> Result<(Vec<u8>, String)> {
    let (payload, digest) = invite_payload(sender, None, None, &[], nonce, pad, suite)?;
    Ok((sign_payload(sender, None, &payload)?, digest))
}

/// The accept of a nested relationship, and its reply digest: a signed-only message from
/// `sender`, a new identifier of ours, to `receiver`, the identifier their nested invite
/// introduced, in answer to the invite whose digest is `invite`. It goes back inside a nested
/// message over the same outer relationship. `suite` is the outer message's.
pub fn accept_nested(
    sender: &Sender,
    receiver: &Vid,
    invite: &str,
    pad: usize,
    suite: Suite,
) -> Result<(Vec<u8>, String)> {
    let (payload, reply) = accept_payload(sender, receiver, invite, pad, suite)?;
    Ok((sign_payload(sender, Some(receiver), &payload)?, reply))
}

/// A relationship forming accept from `sender` to `receiver`, in answer to the invite whose
/// digest is `invite`, and its reply digest. The invite's digest is written as it came.
pub fn accept(
    sender: &Sender,
    receiver: &Keys,
    invite: &str,
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<(Vec<u8>, String)> {
    let (payload, reply) = accept_payload(sender, &receiver.vid, invite, pad, suite)?;
    Ok((
        seal_payload(sender, receiver, &payload, suite, once)?,
        reply,
    ))
}

/// The payload of an accept and its reply digest.
fn accept_payload(
    sender: &Sender,
    receiver: &Vid,
    invite: &str,
    pad: usize,
    suite: Suite,
) -> Result<(Zeroizing<String>, String)> {
    check_digest(invite, "the digest of the invite")?;
    let head = head_text(&sender.keys.vid, Some(receiver))?;
    let start = [
        Kind::Accept.code().as_str(),
        vid_text(Some(&sender.keys.vid))?.as_str(),
    ]
    .concat();
    let reply = digest_over(
        digest_code(suite),
        &[head.as_str(), start.as_str(), invite].concat(),
        "",
    )?;
    let fields = [invite, reply.as_str(), field('B', &vec![0; pad])?.as_str()].concat();
    let payload = payload_group(Kind::Accept, Some(&sender.keys.vid), &fields)?;
    Ok((payload, reply))
}

/// A relationship forming decline from `sender` to `receiver`: it declines the invite whose
/// digest is `digest`, or ends the relationship that invite formed.
pub fn decline(
    sender: &Sender,
    receiver: &Keys,
    digest: &str,
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    check_digest(digest, "the digest")?;
    let fields = [digest, field('B', &vec![0; pad])?.as_str()].concat();
    let payload = payload_group(Kind::Decline, Some(&sender.keys.vid), &fields)?;
    seal_payload(sender, receiver, &payload, suite, once)
}

/// A padding message from `sender` to `receiver`: `pad` bytes that mean nothing, against an
/// observer who counts messages. `nonce` is 16 new random bytes.
pub fn padding(
    sender: &Sender,
    receiver: &Keys,
    nonce: &[u8; 16],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    let fields = [
        nonce_text(nonce)?.as_str(),
        field('B', &vec![0; pad])?.as_str(),
    ]
    .concat();
    let payload = payload_group(Kind::Padding, Some(&sender.keys.vid), &fields)?;
    seal_payload(sender, receiver, &payload, suite, once)
}

/// Refuses text that is not one digest of a function the protocol names.
fn check_digest(text: &str, what: &str) -> Result<()> {
    let (_, used) = digest_field(text, what)?;
    if used != text.len() {
        return err(format!("{what} is one digest, and more follows it"));
    }
    Ok(())
}

/// The digest at the head of `text`, as it is written, and the characters it took.
fn digest_field<'a>(text: &'a str, what: &str) -> Result<(&'a str, usize)> {
    let (primitive, used) = Primitive::parse_text(text)?;
    if primitive.code != "I" && primitive.code != "F" {
        return err(format!(
            "{what} is SHA2-256 (I) or Blake2b-256 (F), not '{}'",
            primitive.code
        ));
    }
    Ok((&text[..used], used))
}

fn nonce_field(text: &str) -> Result<([u8; 16], usize)> {
    let (primitive, used) = Primitive::parse_text(text)?;
    match <[u8; 16]>::try_from(primitive.raw.as_slice()) {
        Ok(nonce) if primitive.code == NONCE => Ok((nonce, used)),
        _ => err(format!(
            "the nonce is 128 bits under the code {NONCE}, not '{}'",
            primitive.code
        )),
    }
}

/// The padding field, which must end the payload. Its bytes are dropped unread.
fn last_padding(text: &str) -> Result<()> {
    let (_, used) = bytes_field('B', text, "the padding field")?;
    if used != text.len() {
        return err("the padding field ends the payload, and more follows it");
    }
    Ok(())
}

/// An invite, read from a verified payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The digest of the invite, as it is written: `I` or `F` and 43 characters.
    pub digest: String,
    pub nonce: [u8; 16],
    /// The route the sender asks the accept to come over. Empty for a direct answer.
    pub reply_path: Vec<Vid>,
    /// The new identifier the invite introduces, if it is a referral.
    pub referral: Option<Referral>,
}

/// The new identifier a referral introduces, with that identifier's signatures. They are
/// not verified until [`Referral::verify`], which needs the new identifier's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referral {
    /// The new identifier as the referral writes it: for a `did:peer:4` its long form, from
    /// which its keys are read.
    pub vid: Vid,
    /// What the new identifier signed, and its signatures with the index of each key.
    pub(crate) signed: Vec<u8>,
    pub(crate) signatures: Vec<(u32, Vec<u8>)>,
}

impl Referral {
    /// What the new identifier signed, and its signatures, each with the index of its key:
    /// with [`Referral::vid`], all that a store which outlives the program keeps of a
    /// referral that waits.
    pub fn signed(&self) -> (&[u8], &[(u32, Vec<u8>)]) {
        (&self.signed, &self.signatures)
    }

    /// A referral as a store kept it: the parts [`Referral::signed`] gave. Nothing is
    /// verified here. [`Referral::verify`] holds the signatures to the new identifier's keys,
    /// as it does for a referral read from a message.
    pub fn kept(vid: Vid, signed: Vec<u8>, signatures: Vec<(u32, Vec<u8>)>) -> Self {
        Self {
            vid,
            signed,
            signatures,
        }
    }

    /// The new identifier as a message names it: the short form of a `did:peer:4`.
    pub fn identifier(&self) -> Result<Vid> {
        named(&self.vid)
    }

    /// Verifies the new identifier's signatures under `keys`, the caller's own resolution of
    /// that identifier, and holds them to its threshold. Gives the indices that signed.
    pub fn verify(&self, keys: &Keys) -> Result<Vec<u32>> {
        keys.check()?;
        if keys.vid != self.identifier()? {
            return err(format!(
                "the referral introduces {}, and the keys are those of {}",
                self.vid, keys.vid
            ));
        }
        verified(keys, &self.signed, &self.signatures)
    }
}

/// An accept, read from a verified payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    /// The digest of the invite it answers, as the accept wrote it.
    pub digest: String,
    /// The digest of the accept itself.
    pub reply_digest: String,
}

/// A decline or cancel, read from a verified payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decline {
    /// The digest of the invite it declines, or either digest of the relationship it ends.
    pub digest: String,
}

/// Whether `digest` is the digest of `code` over the payload with the dummy in its place.
fn digest_holds(digest: &str, before: &str, after: &str) -> Result<bool> {
    // The code is `I` or `F`: `digest_field` read it.
    Ok(digest_over(&digest[..1], before, after)? == digest)
}

impl Payload {
    /// The fields of an invite. Refuses a payload of another type, a field that is not as
    /// the text writes it, anything after the padding, and a digest that is not the
    /// message's own.
    pub fn invite(&self) -> Result<Invite> {
        self.of(Kind::Invite, "an invite")?;
        let fields = self.fields();
        let (digest, mut at) = digest_field(fields, "the digest")?;
        let (nonce, used) = nonce_field(&fields[at..])?;
        let nonce_text = &fields[at..at + used];
        at += used;
        let (hops, used) = list_field(&fields[at..], "the reply path")?;
        let path_text = &fields[at..at + used];
        at += used;
        let reply_path = crate::hop::hops_of(hops, "the reply path")?;
        let (inner, used) = list_field(&fields[at..], "the referral")?;
        at += used;
        last_padding(&fields[at..])?;

        let (referral, named) = if inner.is_empty() {
            (None, empty()?)
        } else {
            let (vid, used) = vid_field(inner, "the new identifier of the referral")?;
            let Some(vid) = vid else {
                return err("the referral has an empty identifier");
            };
            let new_vid = &inner[..used];
            let signatures = signatures_of(&inner[used..], "the signature of the referral")?;
            let signed =
                cesr::to_binary(&[self.start(), digest, nonce_text, path_text, new_vid].concat())?;
            let referral = Referral {
                vid,
                signed,
                signatures,
            };
            (Some(referral), new_vid.to_string())
        };
        let before = [self.head.as_str(), self.start()].concat();
        let after = [nonce_text, path_text, named.as_str()].concat();
        if !digest_holds(digest, &before, &after)? {
            return err("the digest of the invite is not the digest of this message");
        }
        Ok(Invite {
            digest: digest.into(),
            nonce,
            reply_path,
            referral,
        })
    }

    /// The fields of an accept. Its reply digest must be the message's own; whether the
    /// digest it names is of an invite that was sent is for the one who sent it to check.
    pub fn accept(&self) -> Result<Accept> {
        self.of(Kind::Accept, "an accept")?;
        let fields = self.fields();
        let (digest, at) = digest_field(fields, "the digest of the invite")?;
        let (reply, used) = digest_field(&fields[at..], "the reply digest")?;
        last_padding(&fields[at + used..])?;
        let before = [self.head.as_str(), self.start(), digest].concat();
        if !digest_holds(reply, &before, "")? {
            return err("the reply digest of the accept is not the digest of this message");
        }
        Ok(Accept {
            digest: digest.into(),
            reply_digest: reply.into(),
        })
    }

    /// The field of a decline or cancel.
    pub fn decline(&self) -> Result<Decline> {
        self.of(Kind::Decline, "a decline")?;
        let fields = self.fields();
        let (digest, at) = digest_field(fields, "the digest")?;
        last_padding(&fields[at..])?;
        Ok(Decline {
            digest: digest.into(),
        })
    }

    /// Checks a padding message: a nonce and the padding, and nothing else. There is nothing
    /// to give: a receiver discards it.
    pub fn padding(&self) -> Result<()> {
        self.of(Kind::Padding, "a padding message")?;
        let fields = self.fields();
        let (_, at) = nonce_field(fields)?;
        last_padding(&fields[at..])
    }
}

/// The raw bytes of a digest, for the comparison that settles two invites sent at once.
pub(crate) fn digest_raw(digest: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(Primitive::parse_text(digest)?.0.raw))
}
