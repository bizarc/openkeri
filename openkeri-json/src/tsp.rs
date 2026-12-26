//! The operations of the Trust Spanning Protocol, made from `openkeri_tsp`.

use openkeri::kel::Log;
use openkeri::keys::Signer;
use openkeri::threshold::Threshold;
use openkeri::{cesr, keep, Error, Result};
use openkeri_tsp::{self as tsp, keri, peer, Keys, Kind, Message, Payload, Receiver, Sender};
use openkeri_tsp::{Suite, Vid};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{bytes, bytes_of, err, given, optional_text, text, texts, Args};

mod table;

/// The most padding one message is given, in bytes. The limit is this interface's own: a
/// number in the arguments is not let to ask for more memory than a message has use for.
const MAX_PAD: u64 = 1 << 20;

pub(crate) fn vid(args: &Args, name: &str) -> Result<Vid> {
    Vid::new(&text(args, name)?)
}

pub(crate) fn vids(args: &Args, name: &str) -> Result<Vec<Vid>> {
    texts(args, name)?.iter().map(|t| Vid::new(t)).collect()
}

pub(crate) fn names(vids: &[Vid]) -> Vec<&str> {
    vids.iter().map(Vid::as_str).collect()
}

fn part<'a>(args: &'a Args, name: &str) -> Result<&'a Args> {
    match args.get(name) {
        Some(Value::Object(map)) => Ok(map),
        _ => err(format!("the argument '{name}' is missing or is not a map")),
    }
}

/// A refusal of an entry of the map `name`, with the map named.
fn within<T>(name: &str, result: Result<T>) -> Result<T> {
    result.map_err(|e| Error(format!("in '{name}': {}", e.0)))
}

/// An identifier's keys from the map `tsp.keys` gives.
fn keys_in(map: &Args, name: &str) -> Result<Keys> {
    let Some(threshold) = map.get("threshold") else {
        return err(format!("in '{name}': the entry 'threshold' is missing"));
    };
    within(
        name,
        (|| {
            Ok(Keys {
                vid: vid(map, "vid")?,
                signing: texts(map, "signing")?,
                threshold: Threshold::from_json(threshold)?,
                encryption: optional_text(map, "encryption")?,
            })
        })(),
    )
}

pub(crate) fn keys(args: &Args, name: &str) -> Result<Keys> {
    keys_in(part(args, name)?, name)
}

fn keys_map(keys: &Keys) -> Value {
    let mut map = Map::new();
    map.insert("vid".into(), keys.vid.as_str().into());
    map.insert("signing".into(), json!(keys.signing));
    map.insert("threshold".into(), keys.threshold.to_json());
    if let Some(key) = &keys.encryption {
        map.insert("encryption".into(), key.as_str().into());
    }
    Value::Object(map)
}

/// An identifier of the caller's own: its keys, the signers for some of them, and the
/// private key that opens what is sealed to it.
pub(crate) struct Ours {
    name: String,
    pub(crate) keys: Keys,
    signers: Vec<(u32, Signer)>,
    private: Option<Zeroizing<String>>,
}

pub(crate) fn ours(args: &Args, name: &str) -> Result<Ours> {
    let map = part(args, name)?;
    let keys = keys_in(map, name)?;
    let mut signers = Vec::new();
    let seeds = match map.get("seeds") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(seeds)) => &seeds[..],
        Some(_) => return err(format!("in '{name}': 'seeds' is not a list")),
    };
    for entry in seeds {
        let index = entry.get("index").and_then(Value::as_u64);
        let (Some(index), Some(Value::String(seed))) = (index, entry.get("seed")) else {
            return err(format!(
                "in '{name}': each of 'seeds' is a map with 'index', a number, and 'seed', a seed"
            ));
        };
        let Ok(index) = u32::try_from(index) else {
            return err(format!("in '{name}': {index} is not the index of a key"));
        };
        signers.push((index, within(name, Signer::from_qb64(seed, true))?));
    }
    let private = match map.get("private") {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => Some(Zeroizing::new(key.clone())),
        Some(_) => return err(format!("in '{name}': 'private' is not text")),
    };
    Ok(Ours {
        name: name.into(),
        keys,
        signers,
        private,
    })
}

impl Ours {
    /// Makes a message as this identifier, which signs it.
    pub(crate) fn send<T>(&self, make: impl FnOnce(&Sender) -> Result<T>) -> Result<T> {
        if self.signers.is_empty() {
            return err(format!(
                "'{}' signs the message, and has no 'seeds'",
                self.name
            ));
        }
        let signers: Vec<(u32, &Signer)> = self.signers.iter().map(|(i, s)| (*i, s)).collect();
        make(&Sender {
            keys: &self.keys,
            signers: &signers,
        })
    }

    /// This identifier as the one a cipher is opened for.
    pub(crate) fn receiver(&self) -> Result<Receiver<'_>> {
        match &self.private {
            Some(private) => Ok(Receiver {
                keys: &self.keys,
                private,
            }),
            None => err(format!(
                "'{}' opens the cipher, and has no 'private'",
                self.name
            )),
        }
    }
}

fn suite_name(suite: Suite) -> &'static str {
    match suite {
        Suite::Hpke => "hpke",
        Suite::SealedBox => "sealed_box",
    }
}

/// How a message is padded and sealed, with the bytes its cipher uses once.
pub(crate) struct Sealing {
    pub(crate) pad: usize,
    pub(crate) suite: Suite,
    pub(crate) once: Zeroizing<[u8; 32]>,
}

fn pad(args: &Args) -> Result<usize> {
    match args.get("pad") {
        None | Some(Value::Null) => Ok(0),
        Some(value) => match value.as_u64() {
            Some(pad) if pad <= MAX_PAD => Ok(pad as usize),
            Some(_) => err(format!("a message is padded with at most {MAX_PAD} bytes")),
            None => err("the argument 'pad' is not a number of bytes"),
        },
    }
}

pub(crate) fn sealing(args: &Args) -> Result<Sealing> {
    let suite = match optional_text(args, "suite")?.as_deref() {
        None | Some("hpke") => Suite::Hpke,
        Some("sealed_box") => Suite::SealedBox,
        Some(_) => return err("the argument 'suite' is 'hpke' or 'sealed_box'"),
    };
    let mut once = Zeroizing::new([0u8; 32]);
    keep::entropy(&mut once[..])?;
    Ok(Sealing {
        pad: pad(args)?,
        suite,
        once,
    })
}

pub(crate) fn nonce() -> Result<[u8; 16]> {
    let mut nonce = [0u8; 16];
    keep::entropy(&mut nonce)?;
    Ok(nonce)
}

/// A message from the arguments, in binary: CESR text, or a map with its bytes.
pub(crate) fn message_bytes(args: &Args, name: &str) -> Result<Vec<u8>> {
    match args.get(name) {
        Some(Value::String(text)) => cesr::to_binary(text),
        Some(value) => bytes_of(value, name),
        None => err(format!("the argument '{name}' is missing")),
    }
}

/// Binary as an answer gives it. A message is binary and may happen to be UTF-8, so it is
/// never given as text.
pub(crate) fn binary(bytes: &[u8]) -> Value {
    json!({ "bytes": cesr::b64_encode(bytes) })
}

pub(crate) fn sent(message: Vec<u8>) -> Value {
    json!({ "message": binary(&message) })
}

/// The keys of an identifier: a KERI identifier from its log, or a `did:peer:4` from its
/// long form.
fn resolve(args: &Args) -> Result<Value> {
    if let Some(did) = optional_text(args, "did")? {
        if args.contains_key("vid") || args.contains_key("kel") {
            return err("the keys come from 'did', or from 'vid' and 'kel', and both are given");
        }
        let keys = peer::resolve(&did)?;
        return Ok(json!({ "keys": keys_map(&keys), "endpoint": peer::endpoint(&did)? }));
    }
    let vid = vid(args, "vid")?;
    let prefix = keri::aid_of(&vid)?;
    let mut log = Log::new();
    log.process_bytes(&bytes(args, "kel")?)?;
    let Some(kel) = log.kel(prefix) else {
        return err(format!("the log has no event of {prefix}"));
    };
    let Some(state) = kel.state() else {
        return err(format!("the log has no event of {prefix}"));
    };
    Ok(json!({ "keys": keys_map(&keri::keys(&vid, state)?) }))
}

/// The envelope of a message: what it claims, with nothing verified.
fn envelope(message: &Message) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("sender".into(), message.sender().as_str().into());
    if let Some(receiver) = message.receiver() {
        map.insert("receiver".into(), receiver.as_str().into());
    }
    if let Some(suite) = message.suite() {
        map.insert("suite".into(), suite_name(suite).into());
    }
    map
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Application => "application",
        Kind::Control => "control",
        Kind::Hop => "hop",
        Kind::Padding => "padding",
        Kind::Invite => "invite",
        Kind::Accept => "accept",
        Kind::Decline => "decline",
    }
}

/// A payload that was verified, and opened if it was sealed, with what its type holds.
fn opened(payload: &Payload) -> Result<Value> {
    let mut map = Map::new();
    map.insert("kind".into(), kind_name(payload.kind).into());
    map.insert("sender".into(), payload.sender.as_str().into());
    map.insert("written".into(), payload.written.as_str().into());
    if let Some(receiver) = &payload.receiver {
        map.insert("receiver".into(), receiver.as_str().into());
    }
    if let Some(suite) = payload.suite {
        map.insert("suite".into(), suite_name(suite).into());
    }
    map.insert("signed_by".into(), json!(payload.signed_by));
    match payload.kind {
        // The body goes into the answer as it is, with no copy left behind: the answer is
        // wiped whole.
        Kind::Application => {
            map.insert("body".into(), given(&payload.application()?));
        }
        Kind::Control => {
            map.insert("body".into(), given(&payload.control()?));
        }
        Kind::Hop => {
            let hop = payload.hop()?;
            map.insert("hops".into(), json!(names(&hop.hops)));
            map.insert("inner".into(), binary(&hop.bytes));
        }
        Kind::Padding => payload.padding()?,
        Kind::Invite => {
            let invite = payload.invite()?;
            map.insert("digest".into(), invite.digest.into());
            map.insert("nonce".into(), cesr::b64_encode(&invite.nonce).into());
            map.insert("reply_path".into(), json!(names(&invite.reply_path)));
            if let Some(referral) = invite.referral {
                map.insert("referral".into(), referral.vid.as_str().into());
            }
        }
        Kind::Accept => {
            let accept = payload.accept()?;
            map.insert("digest".into(), accept.digest.into());
            map.insert("reply_digest".into(), accept.reply_digest.into());
        }
        Kind::Decline => {
            map.insert("digest".into(), payload.decline()?.digest.into());
        }
    }
    Ok(Value::Object(map))
}

pub(crate) fn run(operation: &str, args: &Args) -> Result<Value> {
    if let Some(operation) = operation.strip_prefix("tsp.table.") {
        return table::run(operation, args);
    }
    match operation {
        "tsp.vid" => Ok(json!({ "vid": keri::vid(&text(args, "prefix")?)?.as_str() })),
        "tsp.peer" => {
            let did = peer::long_form(
                &text(args, "signing")?,
                &text(args, "encryption")?,
                &text(args, "endpoint")?,
            )?;
            Ok(json!({ "vid": peer::short_form(&did)?.as_str(), "did": did }))
        }
        "tsp.keys" => resolve(args),
        "tsp.seal" => {
            let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
            let body = Zeroizing::new(bytes(args, "body")?);
            let how = sealing(args)?;
            sender
                .send(|from| tsp::seal(from, &receiver, &body, how.pad, how.suite, &how.once))
                .map(sent)
        }
        "tsp.sign" => {
            let sender = ours(args, "sender")?;
            let receiver = optional_text(args, "receiver")?
                .map(|text| Vid::new(&text))
                .transpose()?;
            let body = Zeroizing::new(bytes(args, "body")?);
            let pad = pad(args)?;
            sender
                .send(|from| tsp::sign(from, receiver.as_ref(), &body, pad))
                .map(sent)
        }
        "tsp.padding" => {
            let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
            let (how, nonce) = (sealing(args)?, nonce()?);
            sender
                .send(|from| tsp::padding(from, &receiver, &nonce, how.pad, how.suite, &how.once))
                .map(sent)
        }
        "tsp.decline" => {
            let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
            let digest = text(args, "digest")?;
            let how = sealing(args)?;
            sender
                .send(|from| tsp::decline(from, &receiver, &digest, how.pad, how.suite, &how.once))
                .map(sent)
        }
        "tsp.read" => {
            let message = Message::parse(&message_bytes(args, "message")?)?;
            Ok(Value::Object(envelope(&message)))
        }
        "tsp.open" => {
            let message = Message::parse(&message_bytes(args, "message")?)?;
            let sender = keys(args, "sender")?;
            let payload = match args.get("receiver") {
                None | Some(Value::Null) => message.open(&sender, None)?,
                Some(_) => {
                    let receiver = ours(args, "receiver")?;
                    message.open(&sender, Some(&receiver.receiver()?))?
                }
            };
            opened(&payload)
        }
        other => err(format!("'{other}' is not an operation of this crate")),
    }
}
