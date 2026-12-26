//! A message: the envelope, the payload and the signature (the text, sections 3 and 9).
//!
//! In the text domain a direct message is, in order:
//!
//! | part | code | holds |
//! |---|---|---|
//! | frame | `-E` | counts everything up to the signature |
//! | version | `YTSP-BAA` | the protocol and its version, 1.0 |
//! | sender | `4B` family | the sender's identifier |
//! | receiver | `4B` family | the receiver's identifier, or `4BAA` for none |
//! | payload | `4F` or `4C` family, or `-Z` | an HPKE cipher, a sealed box, or the payload in the clear |
//! | signature | `-C`, `-K`, `B#` | the attachment group, the indexed signature group, one signature for each key that signed |
//!
//! The payload under a cipher, or in the clear, is a `-Z` group: the type (`XSCS` for the
//! application's), the sender's identifier again, a padding field, and for the application's
//! payload an `-A` group around one `4B` primitive of the application's bytes.
//!
//! Signatures are made over the binary form of the frame and what it counts. HPKE binds the
//! cipher to the binary form of the version and the two identifiers.

use openkeri::cesr::{self, Counter, Indexed, Primitive};
use openkeri::cipher;
use openkeri::keys::{self, Signer};
use zeroize::{Zeroize, Zeroizing};

use crate::{err, Keys, Result, Vid};

/// The protocol's tag and version 1.0, and the tag alone: what HPKE takes as `info`.
const VERSION: &str = "YTSP-BAA";
const INFO: &[u8] = b"YTSP-";
/// The one way an absent identifier and an empty padding field are written.
pub(crate) const NULL: &str = "4BAA";
/// An Ed25519 signature with the index of its key: the one indexed code the text defines
/// for Ed25519, which holds an index below 64.
const SIGNATURE: &str = "B";

/// How a confidential payload is sealed to the receiver's X25519 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// HPKE in base mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// ChaCha20Poly1305, bound to the version and the two identifiers. Every implementation
    /// of the protocol has it.
    Hpke,
    /// The sealed box of libsodium. The text keeps it as an option and may remove it.
    SealedBox,
}

/// The type of a payload, by its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `XSCS`: the application's bytes, which the protocol does not read.
    Application,
    /// `XCTL`: a generic control message.
    Control,
    /// `XHOP`: a nested or routed message.
    Hop,
    /// `XPAD`: a padding message.
    Padding,
    /// `XRFI`, `XRFA`, `XRFD`: the invitation to a relationship, its acceptance, and its
    /// refusal or end.
    Invite,
    Accept,
    Decline,
}

impl Kind {
    const ALL: [(&'static str, Kind); 7] = [
        ("SCS", Kind::Application),
        ("CTL", Kind::Control),
        ("HOP", Kind::Hop),
        ("PAD", Kind::Padding),
        ("RFI", Kind::Invite),
        ("RFA", Kind::Accept),
        ("RFD", Kind::Decline),
    ];

    /// The code of the type, as a message holds it.
    pub fn code(self) -> String {
        let tag = Self::ALL.iter().find(|(_, kind)| *kind == self);
        format!("X{}", tag.map_or("", |(tag, _)| tag))
    }
}

/// The party that makes a message: its keys as the receiver knows them, and the private half of
/// some of them, each with the place of its public key among the signing keys.
pub struct Sender<'a> {
    pub keys: &'a Keys,
    pub signers: &'a [(u32, &'a Signer)],
}

impl Sender<'_> {
    /// The indices that sign, in order. Refuses signers that could not make a message the
    /// receiver accepts: none, one twice, one that is not the identifier's key at its index,
    /// or too few for the threshold.
    pub(crate) fn indices(&self) -> Result<Vec<u32>> {
        self.keys.check()?;
        let mut indices: Vec<u32> = self.signers.iter().map(|(index, _)| *index).collect();
        indices.sort_unstable();
        if indices.windows(2).any(|pair| pair[0] == pair[1]) {
            return err("two signers are given for one index");
        }
        for (index, signer) in self.signers {
            let Some(key) = self.keys.signing.get(*index as usize) else {
                return err(format!("{} has no signing key {index}", self.keys.vid));
            };
            if cesr::decode(key)?.1 != cesr::decode(&signer.public_key())?.1 {
                return err(format!(
                    "the signer at {index} is not the key {} has there",
                    self.keys.vid
                ));
            }
        }
        if indices.is_empty() || !self.keys.threshold.satisfied_by(&indices) {
            return err(format!(
                "the signers do not meet the threshold of {}",
                self.keys.vid
            ));
        }
        Ok(indices)
    }
}

/// The party a confidential message is sealed to: its keys, and the X25519 private key (`O...`)
/// that goes with its encryption key. In a build with the experiment of the module `pq`, the
/// private key of a hybrid KEM key is what `pq::private_key` writes.
pub struct Receiver<'a> {
    pub keys: &'a Keys,
    pub private: &'a str,
}

/// Whether messages to these keys are sealed with the hybrid KEM.
#[cfg(all(openkeri_unstable, feature = "pq"))]
fn hybrid(keys: &Keys) -> bool {
    let key = keys.encryption.as_deref();
    key.is_some_and(|key| crate::pq::public(key).is_some())
}

/// A variable-size primitive of a family in text. What it is made from is wiped.
pub(crate) fn field(family: char, raw: &[u8]) -> Result<Zeroizing<String>> {
    let mut primitive = Primitive::variable(family, raw)?;
    let text = primitive.text().map(Zeroizing::new);
    primitive.raw.zeroize();
    text
}

/// A group: the count code of `letter`, counting the four-character groups of `inner`.
pub(crate) fn group(letter: char, inner: &str) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(cesr::counter(letter, inner.len() / 4)?);
    text.push_str(inner);
    Ok(text)
}

pub(crate) fn vid_text(vid: Option<&Vid>) -> Result<Zeroizing<String>> {
    match vid {
        Some(vid) => field('B', vid.as_str().as_bytes()),
        None => Ok(Zeroizing::new(NULL.into())),
    }
}

/// The version and the two identifiers: the head of the envelope, and what HPKE binds.
pub(crate) fn head_text(sender: &Vid, receiver: Option<&Vid>) -> Result<String> {
    Ok([
        VERSION,
        vid_text(Some(sender))?.as_str(),
        vid_text(receiver)?.as_str(),
    ]
    .concat())
}

/// The application's payload: the type, the sender, `pad` zero bytes of padding, the bytes.
fn payload_text(sender: Option<&Vid>, pad: usize, body: &[u8]) -> Result<Zeroizing<String>> {
    body_text(Kind::Application, sender, pad, body)
}

/// A payload whose body is one primitive of bytes that the protocol does not read: the
/// application's (`XSCS`) or the generic control payload (`XCTL`).
fn body_text(
    kind: Kind,
    sender: Option<&Vid>,
    pad: usize,
    body: &[u8],
) -> Result<Zeroizing<String>> {
    let bytes = group('A', &field('B', body)?)?;
    let fields = Zeroizing::new([field('B', &vec![0; pad])?.as_str(), bytes.as_str()].concat());
    payload_group(kind, sender, &fields)
}

/// A generic control message from `sender` to `receiver`: `body` under the type `XCTL`,
/// sealed and signed as [`seal`] does an application message.
///
/// The text gives this type the layout of an application payload and reserves its use to
/// itself, and it defines no content for it. So `body` means what the two ends agree it
/// means, and nothing in this crate reads it.
pub fn seal_control(
    sender: &Sender,
    receiver: &Keys,
    body: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    let payload = body_text(Kind::Control, Some(&sender.keys.vid), pad, body)?;
    seal_payload(sender, receiver, &payload, suite, once)
}

/// A payload group: the type, the sender field, and `fields` after them.
pub(crate) fn payload_group(
    kind: Kind,
    sender: Option<&Vid>,
    fields: &str,
) -> Result<Zeroizing<String>> {
    let inner = Zeroizing::new([kind.code().as_str(), vid_text(sender)?.as_str(), fields].concat());
    group('Z', &inner)
}

/// The frame around the envelope's head and the payload, and the signatures over it.
fn finish(sender: &Sender, indices: &[u32], content: &str) -> Result<Vec<u8>> {
    let mut message = cesr::to_binary(&group('E', content)?)?;
    let attached = signatures_text(sender, indices, &message)?;
    message.extend(cesr::to_binary(&attached)?);
    Ok(message)
}

/// The attachment group with one signature over `signed` for each of `indices`.
pub(crate) fn signatures_text(sender: &Sender, indices: &[u32], signed: &[u8]) -> Result<String> {
    let mut signatures = String::new();
    for index in indices {
        let signer = self::signer(sender, *index);
        // An ML-DSA-65 signature has no index: it is the one signature of the identifier's
        // one key.
        #[cfg(all(openkeri_unstable, feature = "pq"))]
        if signer.algorithm() == keys::Algorithm::MlDsa65 {
            signatures.push_str(crate::pq::SIGNATURE);
            signatures.push_str(&cesr::b64_encode(&signer.sign(signed)));
            continue;
        }
        signatures.push_str(
            &Indexed {
                code: SIGNATURE.into(),
                index: *index,
                ondex: None,
                raw: signer.sign(signed),
            }
            .text()?,
        );
    }
    Ok(group('C', &group('K', &signatures)?)?.to_string())
}

fn signer<'a>(sender: &'a Sender, index: u32) -> &'a Signer {
    let found = sender.signers.iter().find(|(at, _)| *at == index);
    found.expect("the indices are the signers'").1
}

/// A confidential message from `sender` to `receiver`: `body` is the application's bytes, sealed
/// to the receiver's encryption key together with `pad` bytes of padding, and the whole is
/// signed. `once` is 32 bytes never used before, from which the cipher's one-time key is made.
///
/// The message is in the binary domain; `openkeri::cesr::to_text` gives its text.
pub fn seal(
    sender: &Sender,
    receiver: &Keys,
    body: &[u8],
    pad: usize,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    let payload = payload_text(Some(&sender.keys.vid), pad, body)?;
    seal_payload(sender, receiver, &payload, suite, once)
}

/// A confidential message around `payload`, a payload group in text.
pub(crate) fn seal_payload(
    sender: &Sender,
    receiver: &Keys,
    payload: &str,
    suite: Suite,
    once: &[u8; 32],
) -> Result<Vec<u8>> {
    let indices = sender.indices()?;
    receiver.check()?;
    let Some(public) = &receiver.encryption else {
        return err(format!("{} has no encryption key", receiver.vid));
    };
    let head = head_text(&sender.keys.vid, Some(&receiver.vid))?;
    let plain = Zeroizing::new(cesr::to_binary(payload)?);
    let aad = cesr::to_binary(&head)?;
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    if let Some(hybrid) = crate::pq::public(public) {
        // The KEM is the one of the receiver's key; the sealed box has no hybrid form.
        if suite != Suite::Hpke {
            return err(format!(
                "{} has a key of the hybrid KEM, which a sealed box cannot seal to",
                receiver.vid
            ));
        }
        let sealed = crate::pq::seal(&hybrid, INFO, &aad, &plain, once)?;
        return finish(sender, &indices, &[head, sealed].concat());
    }
    let sealed = match suite {
        Suite::Hpke => cipher::encrypt_hpke(public, INFO, &aad, &plain, once)?,
        Suite::SealedBox => cipher::encrypt('C', public, &plain, once)?,
    };
    finish(sender, &indices, &[head, sealed].concat())
}

/// A signed-only message around `payload`, a payload group in text.
pub(crate) fn sign_payload(
    sender: &Sender,
    receiver: Option<&Vid>,
    payload: &str,
) -> Result<Vec<u8>> {
    let indices = sender.indices()?;
    let head = head_text(&sender.keys.vid, receiver)?;
    finish(sender, &indices, &[head.as_str(), payload].concat())
}

/// A signed-only message from `sender`: `body` and `pad` bytes of padding in the clear, which
/// anyone who knows the sender's keys can verify. `receiver` is whom the envelope names, if
/// anyone. The sender field of the payload is left empty, as the text allows: the envelope
/// names the sender.
pub fn sign(sender: &Sender, receiver: Option<&Vid>, body: &[u8], pad: usize) -> Result<Vec<u8>> {
    let indices = sender.indices()?;
    let head = head_text(&sender.keys.vid, receiver)?;
    let payload = payload_text(None, pad, body)?;
    finish(
        sender,
        &indices,
        &[head.as_str(), payload.as_str()].concat(),
    )
}

/// The signatures of an attachment group in text, each with the index of its key.
pub(crate) fn signatures_of(attached: &str, what: &str) -> Result<Vec<(u32, Vec<u8>)>> {
    let group = whole_group('C', attached, what)?;
    let mut indexed = whole_group('K', group, "the signature group")?;
    let mut signatures: Vec<(u32, Vec<u8>)> = Vec::new();
    while !indexed.is_empty() {
        #[cfg(all(openkeri_unstable, feature = "pq"))]
        if let Some(raw) = indexed.strip_prefix(crate::pq::SIGNATURE) {
            if !signatures.is_empty() || indexed.len() != crate::pq::SIGNATURE_CHARS {
                return err(
                    "an ML-DSA-65 signature names no key, so it is the one signature of its group",
                );
            }
            return Ok(vec![(0, cesr::b64_decode(raw)?)]);
        }
        let (signature, used) = Indexed::parse_text(indexed)?;
        if signature.code != SIGNATURE {
            return err(format!(
                "'{}' is not the code of a signature this crate reads: Ed25519 with its index, B",
                signature.code
            ));
        }
        if signatures
            .iter()
            .any(|(index, _)| *index == signature.index)
        {
            return err(format!("two signatures name the key {}", signature.index));
        }
        signatures.push((signature.index, signature.raw));
        indexed = &indexed[used..];
    }
    if signatures.is_empty() {
        return err("the message has no signature");
    }
    Ok(signatures)
}

/// Verifies each of `signatures` over `signed` under the key of `keys` at its index, and
/// holds them to the threshold. Gives the indices that signed.
pub(crate) fn verified(
    keys: &Keys,
    signed: &[u8],
    signatures: &[(u32, Vec<u8>)],
) -> Result<Vec<u32>> {
    let mut signed_by = Vec::with_capacity(signatures.len());
    for (index, signature) in signatures {
        let Some(key) = keys.signing.get(*index as usize) else {
            return err(format!("{} has no signing key {index}", keys.vid));
        };
        if !keys::verify(key, signed, signature)? {
            return err(format!("the signature of key {index} does not verify"));
        }
        signed_by.push(*index);
    }
    if !keys.threshold.satisfied_by(&signed_by) {
        return err(format!(
            "the signatures do not meet the threshold of {}",
            keys.vid
        ));
    }
    Ok(signed_by)
}

/// The payload as the message holds it: a cipher primitive, or the payload group in the clear.
#[derive(Clone, PartialEq, Eq)]
enum Body {
    Sealed(Suite, String),
    Clear(String),
}

/// A message as it arrived, taken apart and not yet trusted: nothing here is verified until
/// [`Message::open`].
#[derive(Clone)]
pub struct Message {
    sender: Vid,
    receiver: Option<Vid>,
    /// The version and the two identifiers, in text, as they arrived.
    head: String,
    body: Body,
    /// The frame and what it counts, in binary: what the signatures are over.
    signed: Vec<u8>,
    signatures: Vec<(u32, Vec<u8>)>,
}

/// The count code of `letter` at the head of `text`, which counts all the rest of it.
pub(crate) fn whole_group<'a>(letter: char, text: &'a str, what: &str) -> Result<&'a str> {
    let (counter, used) = Counter::parse_text(text)?;
    if counter.is_genus_version() || counter.letter() != letter {
        return err(format!("{what} starts with the count code -{letter}"));
    }
    let inner = &text[used..];
    if counter.count.saturating_mul(4) != inner.len() as u64 {
        return err(format!(
            "the count code of {what} counts {} groups, and {} follow it",
            counter.count,
            inner.len() / 4
        ));
    }
    Ok(inner)
}

/// The bytes of a variable-size primitive of `family` at the head of `text`, and the characters
/// it took. No bytes are written one way only: under the short code with no lead bytes.
pub(crate) fn bytes_field(family: char, text: &str, what: &str) -> Result<(Vec<u8>, usize)> {
    let (primitive, used) = Primitive::parse_text(text)?;
    let code = primitive.code.as_str();
    if cesr::sizes(code)?.full.is_some() || !code.ends_with(family) {
        return err(format!(
            "{what} is a primitive of the {family} family, not '{code}'"
        ));
    }
    if primitive.raw.is_empty() && used != NULL.len() {
        return err(format!("{what} is empty, which is written {NULL}"));
    }
    Ok((primitive.raw, used))
}

pub(crate) fn vid_field(text: &str, what: &str) -> Result<(Option<Vid>, usize)> {
    let (raw, used) = bytes_field('B', text, what)?;
    if raw.is_empty() {
        return Ok((None, used));
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return err(format!("{what} is not text"));
    };
    Ok((Some(Vid::new(text)?), used))
}

impl Message {
    /// Takes apart one message in the binary domain. Anything after the signature is refused,
    /// as is a primitive whose unused bits are not zero.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_text(&cesr::to_text(bytes)?)
    }

    /// Takes apart one message in the text domain.
    pub fn parse_text(text: &str) -> Result<Self> {
        if !text.is_ascii() || !text.len().is_multiple_of(4) {
            return err("a message in text is whole groups of four Base64 characters");
        }
        let (frame, used) = Counter::parse_text(text)?;
        if frame.is_genus_version() || frame.letter() != 'E' {
            return err("a message starts with the count code -E");
        }
        let counted = usize::try_from(frame.count)
            .ok()
            .and_then(|groups| groups.checked_mul(4))
            .and_then(|chars| chars.checked_add(used));
        let Some((framed, attached)) = counted.and_then(|end| text.split_at_checked(end)) else {
            return err("the message ends before what its frame counts");
        };
        let content = &framed[used..];

        let (version, mut at) = Primitive::parse_text(content)?;
        if version.code != "Y" || !version.soft.starts_with(&VERSION[1..5]) {
            return err("the envelope does not start with the protocol's code, YTSP-");
        }
        if !version.soft[4..].starts_with(&VERSION[5..6]) {
            return err("the message is not of major version 1 of the protocol");
        }
        let (sender, used) = vid_field(&content[at..], "the sender")?;
        at += used;
        let Some(sender) = sender else {
            return err("the envelope names no sender");
        };
        let (receiver, used) = vid_field(&content[at..], "the receiver")?;
        at += used;
        let head = content[..at].to_string();

        let rest = &content[at..];
        let body = if rest.starts_with('-') {
            whole_group('Z', rest, "the payload")?;
            Body::Clear(rest.into())
        } else {
            let (primitive, used) = Primitive::parse_text(rest)?;
            let code = primitive.code.as_str();
            let suite = match (cesr::sizes(code)?.full, &code[code.len() - 1..]) {
                (None, "F") => Suite::Hpke,
                (None, "C") => Suite::SealedBox,
                _ => {
                    return err(format!(
                        "'{code}' is not the code of a cipher the protocol uses"
                    ))
                }
            };
            if used != rest.len() {
                return err("the frame counts more than the envelope and its cipher");
            }
            if receiver.is_none() {
                return err("a confidential message names its receiver");
            }
            Body::Sealed(suite, rest.into())
        };

        let signatures = signatures_of(attached, "the signature")?;
        Ok(Self {
            sender,
            receiver,
            head,
            body,
            signed: cesr::to_binary(framed)?,
            signatures,
        })
    }

    /// The sender the envelope names. It is a claim until [`Message::open`] verifies it.
    pub fn sender(&self) -> &Vid {
        &self.sender
    }

    /// The receiver the envelope names, if any.
    pub fn receiver(&self) -> Option<&Vid> {
        self.receiver.as_ref()
    }

    /// How the payload is sealed, or `None` when it is in the clear.
    pub fn suite(&self) -> Option<Suite> {
        match &self.body {
            Body::Sealed(suite, _) => Some(*suite),
            Body::Clear(_) => None,
        }
    }

    /// Verifies the message and opens its payload, in the order of the text's receiver
    /// procedure: the signatures, then the cipher, then the sender field.
    ///
    /// `sender` is the keys of the sender the envelope names, as the caller's own resolution
    /// of that identifier gives them. Every signature must be by one of those keys and verify,
    /// and together they must meet the threshold.
    ///
    /// A confidential message needs `receiver`: it must be the one the envelope names, and its
    /// private key opens the cipher. The sender field under the cipher must name the sender.
    /// A signed-only message opens with no receiver; if one is given and the envelope names
    /// another, the message is refused.
    ///
    /// **This crate's own:** in a signed-only payload the text lets the sender field be empty
    /// and is silent on a field that names someone else. That is refused here.
    pub fn open(&self, sender: &Keys, receiver: Option<&Receiver>) -> Result<Payload> {
        self.open_in(sender, receiver, false)
    }

    /// As [`Message::open`]. With `nested`, the message came inside a sealed one, and an
    /// invite or an accept in the clear may then name its sender by the form that introduces
    /// it: the outer cipher is what hid it.
    pub(crate) fn open_in(
        &self,
        sender: &Keys,
        receiver: Option<&Receiver>,
        nested: bool,
    ) -> Result<Payload> {
        sender.check()?;
        // The envelope may name the sender by the form that introduces it (the text, under
        // "VID Syntax"): the long form of a `did:peer:4`. The identifier is the short form,
        // whichever of the two the envelope has, and whichever the caller's keys are under.
        let short = |vid: &Vid| crate::control::named(vid).unwrap_or_else(|_| vid.clone());
        let from = short(&sender.vid);
        let introduced = short(&self.sender) != self.sender;
        if short(&self.sender) != from || (introduced && !introduces(&self.sender, &from)) {
            return err(format!(
                "the message is from {}, and the keys are those of {}",
                self.sender, sender.vid
            ));
        }
        let signed_by = verified(sender, &self.signed, &self.signatures)?;

        if let (Some(receiver), Some(named)) = (receiver, &self.receiver) {
            if receiver.keys.vid != *named {
                return err(format!(
                    "the message is to {named}, not to {}",
                    receiver.keys.vid
                ));
            }
        }
        let text = match (&self.body, receiver) {
            (Body::Clear(text), _) => Zeroizing::new(text.clone()),
            (Body::Sealed(..), None) => {
                return err("the message is confidential: it opens with the receiver's key")
            }
            (Body::Sealed(suite, sealed), Some(receiver)) => {
                let plain = match suite {
                    #[cfg(all(openkeri_unstable, feature = "pq"))]
                    _ if hybrid(receiver.keys) => {
                        if *suite != Suite::Hpke {
                            return err("a sealed box has no hybrid form, and the receiver's key is of the hybrid KEM");
                        }
                        crate::pq::open(
                            sealed,
                            receiver.private,
                            INFO,
                            &cesr::to_binary(&self.head)?,
                        )?
                    }
                    Suite::Hpke => cipher::decrypt_hpke(
                        sealed,
                        receiver.private,
                        INFO,
                        &cesr::to_binary(&self.head)?,
                    )?,
                    Suite::SealedBox => cipher::decrypt(sealed, receiver.private)?,
                };
                Zeroizing::new(cesr::to_text(&plain)?)
            }
        };

        let inner = whole_group('Z', &text, "the payload")?;
        let (tag, used) = Primitive::parse_text(inner)?;
        let known = Kind::ALL.iter().find(|(soft, _)| *soft == tag.soft);
        let Some((_, kind)) = known.filter(|_| tag.code == "X") else {
            return err("the payload is of no type the protocol defines");
        };
        let hidden = self.suite().is_some() || nested;
        if introduced && !(matches!(kind, Kind::Invite | Kind::Accept) && hidden) {
            return err(
                "the long form of a did:peer:4 names the sender only in the invite or the accept that introduces it",
            );
        }
        let (named, more) = vid_field(&inner[used..], "the sender field of the payload")?;
        match (named, self.suite()) {
            (Some(named), _) if named == self.sender => {}
            (None, None) => {}
            (None, Some(_)) => return err("a confidential payload names its sender"),
            (Some(_), _) => return err("the payload names a sender other than the envelope's"),
        }
        let tag = text.len() - inner.len();
        let fields = tag + used + more;
        Ok(Payload {
            head: self.head.clone(),
            tag,
            kind: *kind,
            sender: from,
            written: self.sender.clone(),
            receiver: self.receiver.clone(),
            suite: self.suite(),
            signed_by,
            text,
            fields,
        })
    }
}

/// The list at the head of `text`: what its count code counts, and the characters it took
/// with its code.
pub(crate) fn list_field<'a>(text: &'a str, what: &str) -> Result<(&'a str, usize)> {
    let (counter, used) = Counter::parse_text(text)?;
    if counter.is_genus_version() || counter.letter() != 'J' {
        return err(format!("{what} starts with the count code -J"));
    }
    let end = usize::try_from(counter.count)
        .ok()
        .and_then(|groups| groups.checked_mul(4))
        .and_then(|chars| chars.checked_add(used));
    match end.and_then(|end| text.get(used..end).map(|inner| (inner, end))) {
        Some(found) => Ok(found),
        None => err(format!("{what} ends before what its count code counts")),
    }
}

/// Whether `written` is the long form of a `did:peer:4` whose document resolves to `vid`.
fn introduces(written: &Vid, vid: &Vid) -> bool {
    written.as_str().starts_with("did:peer:4")
        && crate::peer::resolve(written.as_str()).is_ok_and(|keys| keys.vid == *vid)
}

/// A payload whose message has been verified, and opened if it was sealed.
pub struct Payload {
    /// The type of the payload.
    pub kind: Kind,
    /// The sender, whose signatures verified.
    pub sender: Vid,
    /// The sender as the envelope names it. It is another string than `sender` only in an
    /// invite or an accept that introduces a `did:peer:4` by its long form.
    pub written: Vid,
    /// The receiver the envelope names, if any.
    pub receiver: Option<Vid>,
    /// How the payload was sealed, or `None` when it came in the clear.
    pub suite: Option<Suite>,
    /// The places of the sender's keys that signed.
    pub signed_by: Vec<u32>,
    /// The version and the two identifiers of the envelope, in text.
    pub(crate) head: String,
    text: Zeroizing<String>,
    /// Where the type starts in `text`, and where the fields after the sender field do.
    tag: usize,
    fields: usize,
}

impl Payload {
    /// The payload group in text, from its count code. It is wiped when dropped.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The type and the sender field, in text: what a digest of the payload starts with.
    pub(crate) fn start(&self) -> &str {
        &self.text[self.tag..self.fields]
    }

    /// The fields after the sender field, in text.
    pub(crate) fn fields(&self) -> &str {
        &self.text[self.fields..]
    }

    /// Refuses a payload of another type than `kind`, with its type named.
    pub(crate) fn of(&self, kind: Kind, what: &str) -> Result<()> {
        if self.kind != kind {
            return err(format!(
                "a payload of type {} is not {what}",
                self.kind.code()
            ));
        }
        Ok(())
    }

    /// The application's bytes. The padding is dropped unread. A payload of any other type is
    /// refused, with its type named.
    pub fn application(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.of(Kind::Application, "the application's")?;
        self.body("the application's bytes")
    }

    /// The bytes of a generic control payload, which this crate does not read further. The
    /// padding is dropped unread. A payload of any other type is refused, with its type
    /// named.
    pub fn control(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.of(Kind::Control, "a generic control payload")?;
        self.body("the control payload's bytes")
    }

    /// The body after the padding field: one group around exactly one primitive of bytes.
    fn body(&self, what: &str) -> Result<Zeroizing<Vec<u8>>> {
        let fields = &self.text[self.fields..];
        let (mut padding, used) = bytes_field('B', fields, "the padding field")?;
        padding.zeroize();
        let stream = whole_group('A', &fields[used..], what)?;
        let (body, used) = bytes_field('B', stream, what)?;
        let body = Zeroizing::new(body);
        if used != stream.len() {
            return err(format!("{what} are one primitive, and more follows it"));
        }
        Ok(body)
    }
}
