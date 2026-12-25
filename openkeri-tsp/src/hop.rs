//! A message inside a message: the payload of type `XHOP` (the text, "Nested Messages" and
//! "Routed Messages Through Intermediaries").
//!
//! The payload is its type, the sender, a list of hops, padding, and then a whole message
//! with its own envelope, payload and signature, which runs to the end of the payload:
//!
//! - **Nested**, with an empty list: the inner message is for the receiver of the outer one,
//!   and the outer cipher hides the inner pair of identifiers from everyone else.
//! - **Routed**, with hops: the receiver is an intermediary, which sends the inner message on
//!   to the first hop of the list with the rest of the list. The last hop is the identifier
//!   by which the destination is known to the last intermediary.
//!
//! The outer message is sealed: the text requires it, since the outer cipher is what hides
//! the inner message. The inner one is sealed or signed only.

use zeroize::Zeroizing;

use crate::message::{bytes_field, field, group, list_field, payload_group, seal_payload};
use crate::message::{vid_field, vid_text};
use crate::{err, Keys, Kind, Message, Payload, Receiver, Result, Sender, Suite, Vid};

/// The most hops a payload is read or made with. The text sets no limit; an endpoint needs
/// one, so that a message cannot make a chain of intermediaries work without end.
pub const MAX_HOPS: usize = 16;

/// A hop list in text: its count code, which counts the identifiers' characters in fours and
/// not the identifiers, and each identifier as an envelope writes it.
pub(crate) fn hops_text(hops: &[Vid]) -> Result<Zeroizing<String>> {
    if hops.len() > MAX_HOPS {
        return err(format!("a hop list has at most {MAX_HOPS} identifiers"));
    }
    let mut inner = Zeroizing::new(String::new());
    for hop in hops {
        inner.push_str(&vid_text(Some(hop))?);
    }
    group('J', &inner)
}

/// The identifiers of a hop list: `inner` is what its count code counts.
pub(crate) fn hops_of(mut inner: &str, what: &str) -> Result<Vec<Vid>> {
    let mut hops = Vec::new();
    while !inner.is_empty() {
        let (vid, used) = vid_field(inner, &format!("an identifier of {what}"))?;
        let Some(vid) = vid else {
            return err(format!("{what} has an empty identifier"));
        };
        if hops.len() == MAX_HOPS {
            return err(format!("{what} has more than {MAX_HOPS} identifiers"));
        }
        hops.push(vid);
        inner = &inner[used..];
    }
    Ok(hops)
}

/// A nested message: `inner`, a whole message in binary, sealed from `sender` to `receiver`
/// with `pad` bytes of padding. The pair is the outer relationship; the inner message is
/// between two other identifiers of the same two endpoints.
pub fn nest(
    sender: &Sender,
    receiver: &Keys,
    inner: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    wrap(sender, receiver, &[], inner, pad, suite, once)
}

/// A routed message: `inner`, a whole message in binary, sealed from `sender` to `receiver`,
/// the first intermediary, with the rest of the path in `hops`. The last of `hops` is the
/// identifier by which the destination is known to the last intermediary. With one
/// intermediary, `hops` is that identifier alone.
pub fn route(
    sender: &Sender,
    receiver: &Keys,
    hops: &[Vid],
    inner: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    if hops.is_empty() {
        return err(
            "a routed message has a hop after its receiver: with none it is a nested message",
        );
    }
    wrap(sender, receiver, hops, inner, pad, suite, once)
}

// The arguments are those of `route`.
#[allow(clippy::too_many_arguments)]
fn wrap(
    sender: &Sender,
    receiver: &Keys,
    hops: &[Vid],
    inner: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    // The inner message is one whole message, as its receiver will hold it to.
    Message::parse(inner)?;
    pass_on(sender, receiver, hops, inner, pad, suite, once)
}

/// As `wrap`, for an intermediary: `inner` goes on as it came, and is not looked into. The
/// text has an intermediary not process the identifiers of the message it passes on.
// The arguments are those of `route`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pass_on(
    sender: &Sender,
    receiver: &Keys,
    hops: &[Vid],
    inner: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    let fields = Zeroizing::new(
        [
            hops_text(hops)?.as_str(),
            field('B', &vec![0; pad])?.as_str(),
            openkeri::cesr::to_text(inner)?.as_str(),
        ]
        .concat(),
    );
    let payload = payload_group(Kind::Hop, Some(&sender.keys.vid), &fields)?;
    seal_payload(sender, receiver, &payload, suite, once)
}

/// A nested or routed payload, read from a verified payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// The rest of the path. Empty for a nested message, which is for the one who opened it.
    /// Otherwise the first is where the inner message goes next.
    pub hops: Vec<Vid>,
    /// The inner message in binary, as it arrived. It is not yet taken apart: an
    /// intermediary sends it on unread.
    pub bytes: Vec<u8>,
}

impl Hop {
    /// The inner message, taken apart. Nothing in it is verified yet.
    pub fn message(&self) -> Result<Message> {
        Message::parse(&self.bytes)
    }

    /// Verifies and opens the inner message as [`Message::open`] does, for the one the
    /// nested message was for. One difference: an invite or an accept in the clear may name
    /// its sender by the long form of a `did:peer:4`, as the invite and the accept of a
    /// nested relationship do. The outer cipher hid it.
    pub fn open(&self, sender: &Keys, receiver: Option<&Receiver>) -> Result<Payload> {
        self.message()?.open_in(sender, receiver, true)
    }
}

impl Payload {
    /// The hops and the inner message of a nested or routed payload. Refuses a payload of
    /// another type, one that came in the clear, and a hop list that is not whole or is too
    /// long. The inner message is whatever follows the padding, to the end of the payload.
    pub fn hop(&self) -> Result<Hop> {
        self.of(Kind::Hop, "a nested or routed message")?;
        if self.suite.is_none() {
            return err("a nested or routed message is sealed, and this one is in the clear");
        }
        let fields = self.fields();
        let (list, mut at) = list_field(fields, "the hop list")?;
        let hops = hops_of(list, "the hop list")?;
        let (mut padding, used) = bytes_field('B', &fields[at..], "the padding field")?;
        zeroize::Zeroize::zeroize(&mut padding);
        at += used;
        if at == fields.len() {
            return err(
                "a nested or routed message has a message inside it, and this one has none",
            );
        }
        let bytes = openkeri::cesr::to_binary(&fields[at..])?;
        Ok(Hop { hops, bytes })
    }
}
