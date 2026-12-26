//! `openkeri` and its sibling crates as one function over JSON, for a host that is not Rust:
//! [`call`] takes the name of an operation and its arguments, and answers `{"ok":true,...}` or
//! `{"ok":false,"error":"..."}`.
//!
//! The operations are those of [`openkeri::api`], and the ones listed here, which are made
//! from the sibling crates. An operation whose name starts with `webs.` or `tsp.` is answered
//! here; every other is given to [`openkeri::api::call`] as it came. The C library of `openkeri-c` and the
//! WebAssembly build of the Node package are this function.
//!
//! The rules of [`openkeri::api`] hold for the operations here too: an argument or an answer
//! that holds a stream, a file or a credential is text where its bytes are UTF-8, and
//! otherwise a map with one entry, `{"bytes": "..."}`, the bytes in URL-safe Base64 without
//! padding.
//!
//! # did:webs
//!
//! From [`openkeri_webs`], which follows the specification of the Trust over IP Foundation at
//! its draft v0.10.3. Nothing here opens a connection: the caller fetches and serves the two
//! files.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `webs.parse` | `did` (alone, or with `versionId` and `transformKeys`), or `url` (of a `did.json`) | `did`, `host`, `port`, `path`, `aid`, `web`, `keri`, `document_url`, `stream_url`, `version`, `keys` |
//! | `webs.did` | `host`, `aid`, and optionally `port`, `path` | as `webs.parse` |
//! | `webs.schema` | | `schema`, `said`, `rules` |
//! | `webs.designate` | `issuer`, `registry`, `ids`, `dt` | `credential`, `said` |
//! | `webs.designated` | `aid`, `stream`, and optionally `credentials` | `ids` |
//! | `webs.document` | `did`, `stream`, and optionally `credentials`, `delegator_oobi` | `document`, `metadata` |
//! | `webs.publish` | `did`, `stream`, and optionally `credentials`, `delegator_oobi` | `did_json`, `keri_cesr`, `document`, `metadata` |
//! | `webs.resolve` | `did`, `did_json`, `keri_cesr`, and optionally `streams`, `notices` | `resolved`, `resolution` |
//! | `webs.to_web`, `webs.to_webs` | `document` | `document` |
//!
//! `stream` is what the controller holds of the identifier: its key event log, after the log
//! of each delegator above it; the signed replies behind its services; and the events of the
//! registry of each designated aliases credential. A party gives these with `party.log` and
//! `party.replies`. `credentials` is a list of the designated aliases credentials, each as
//! `webs.designate` made it. The whole is read as a resolver reads a `keri.cesr`: every
//! message must verify, and a call is refused where one does not.
//!
//! `webs.designate` makes the credential and does not issue it: the issuer's registry takes
//! the issuance event (`issue`), and the issuer's log anchors it.
//!
//! `webs.document` derives the document from the stream. With a `versionId` in `did`, the
//! document is the one the identifier had at that key event. `webs.publish` gives the two
//! files of the identifier: `did_json` is the `did:web` form of the document, and `keri_cesr`
//! is the stream that proves it, in the order the reference implementation writes one.
//!
//! `webs.resolve` follows the specification's procedure over the two files as the caller
//! fetched them; a file that could not be fetched is left out or null. `streams` is the
//! `keri.cesr` of other `did:webs` identifiers of the same KERI identifier, and `notices` is
//! the key state notices the caller's watchers gave, each as `party.notice` gives one and
//! verified by the caller: a stream that forks from either fails. The answer is `ok` whether
//! or not the identifier resolved: `resolved` is true where it did, and `resolution` is the result as
//! DID Resolution has it, with `didDocument`, `didResolutionMetadata` and
//! `didDocumentMetadata`, or with the `error` of a resolution that failed. Only arguments
//! that cannot be read are refused.
//!
//! # The Trust Spanning Protocol
//!
//! From [`openkeri_tsp`], which follows the protocol of the Trust over IP Foundation at its
//! Release 1.0. A message is bytes here: nothing opens a connection, and the caller sends
//! and receives. The experiment with post-quantum keys is left out.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `tsp.vid` | `prefix` (of a KERI identifier) | `vid` |
//! | `tsp.peer` | `signing`, `encryption`, `endpoint` | `did`, `vid` |
//! | `tsp.keys` | `did` (a `did:peer:4` in its long form), or `vid` and `kel` | `keys`, and for a `did` its `endpoint` |
//! | `tsp.seal` | `sender`, `receiver`, `body`, and optionally `pad`, `suite` | `message` |
//! | `tsp.sign` | `sender`, `body`, and optionally `receiver` (an identifier), `pad` | `message` |
//! | `tsp.padding` | `sender`, `receiver`, and optionally `pad`, `suite` | `message` |
//! | `tsp.decline` | `sender`, `receiver`, `digest`, and optionally `pad`, `suite` | `message` |
//! | `tsp.read` | `message` | `sender`, and where the message has them `receiver`, `suite` |
//! | `tsp.open` | `message`, `sender`, and for a sealed message `receiver` | `kind`, `sender`, `written`, `receiver`, `suite`, `signed_by`, and what the kind holds |
//!
//! **Identifiers and keys.** `tsp.vid` writes a KERI prefix as `urn:keri:` and the prefix.
//! `tsp.peer` makes a `did:peer:4` from an Ed25519 signing key (`key` gives one from a seed),
//! an X25519 key (`hpke.key`) and the address of its endpoint: `did` is its long form, with
//! its document in it, and `vid` the short form that messages name. `tsp.keys` gives what an
//! identifier's own method binds to it, as a map: `vid`, `signing` (a list of keys),
//! `threshold` and `encryption`. For a `did` they are read from its document. For a KERI
//! identifier, a `urn:keri:` or a `did:webs`, they are those of the state that `kel`, its
//! key event log, has reached: every message of the log must verify.
//!
//! Wherever an operation takes an identifier's keys (`sender` of `tsp.open`, `receiver` of
//! the others) it takes that map. The identifier that makes or opens a message is the same
//! map with what its holder alone has: `seeds`, a list of maps with `index`, the place of a
//! key in `signing`, and `seed`, its seed (`A...`), for as many keys as the threshold asks;
//! and `private`, the X25519 private key (`O...`) that opens what is sealed to it. A map
//! with neither is refused where the operation signs or opens.
//!
//! **Messages.** A `message` in an answer is binary, a map `{"bytes": "..."}`. As an argument
//! it is that map, or the message as CESR text. `body` is text or bytes, as a stream is.
//! `pad` is a number of bytes of padding, none where it is left out and at most 1,048,576,
//! which is this interface's own limit. `suite` is `hpke` (the default) or `sealed_box`.
//! Each operation that seals draws the bytes its cipher uses once, and the nonce of an
//! invite or of a padding message, from the operating system, so two calls give two
//! messages. `tsp.sign` makes a signed-only message, which is the same each time.
//!
//! `tsp.read` takes a message apart and verifies nothing: its answer is what the envelope
//! claims, for the caller to find the sender's keys by. `tsp.open` verifies the signatures
//! under `sender`, opens the cipher with `private` of `receiver`, and answers by `kind`:
//!
//! | `kind` | holds |
//! |---|---|
//! | `application`, `control` | `body` |
//! | `invite` | `digest`, `nonce`, `reply_path`, and for a referral `referral`, the new identifier as it is written |
//! | `accept` | `digest`, `reply_digest` |
//! | `decline` | `digest` |
//! | `hop` | `hops`, and `inner`, the message inside |
//! | `padding` | |
//!
//! `written` is the sender as the envelope names it, which is another string than `sender`
//! only where an invite or an accept introduces a `did:peer:4` by its long form.
//!
//! **A table of relationships.** `tsp.open` holds a message to no relationship. A table does:
//! it keeps which identifier of ours stands in what relation to which of theirs, makes the
//! messages that form and end a relationship, and takes an arriving message only where the
//! protocol lets it, as [`openkeri_tsp::Table`] describes. A table is kept behind a number,
//! as a party is, from `tsp.table.open` to `tsp.table.close`, and belongs to the thread that
//! opened it. Every other operation takes that number as `table`.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `tsp.table.open` | optionally `records` | `table` |
//! | `tsp.table.export` | | `records` |
//! | `tsp.table.close` | | `closed` |
//! | `tsp.table.state` | `local`, `remote` | `state`, `sends`, and where they exist `digest`, `reply_digest`, `path` |
//! | `tsp.table.invite` | `sender`, `receiver`, and optionally `reply_path` | `message` |
//! | `tsp.table.accept`, `tsp.table.decline` | `sender`, `receiver` | `message` |
//! | `tsp.table.seal`, `tsp.table.control` | `sender`, `receiver`, `body` | `message` |
//! | `tsp.table.refer` | `sender`, `new`, `receiver`, and optionally `written`, `reply_path` | `message` |
//! | `tsp.table.accept_referral`, `tsp.table.decline_referral` | `digest`, `sender`, `receiver` | `message` |
//! | `tsp.table.invite_nested` | `new`, `outer`, `receiver` | `message` |
//! | `tsp.table.accept_nested` | `digest`, `new`, `their_new`, `outer`, `receiver` | `message` |
//! | `tsp.table.nest` | `inner`, `outer`, `receiver` | `message` |
//! | `tsp.table.set_route` | `local`, `remote`, `via`, `hops` | |
//! | `tsp.table.set_route_back` | `local`, `remote`, `via`, `ours` | |
//! | `tsp.table.route` | `inner`, `via`, `first` | `message` |
//! | `tsp.table.forward` | `next`, `hops`, `inner`, `sender`, `receiver` | `message` |
//! | `tsp.table.receive` | `message`, `sender`, `local` | an event |
//! | `tsp.table.receive_nested` | `nested`, `sender`, and optionally `local` | an event |
//! | `tsp.table.forget` | `nested` | `forgotten` |
//!
//! Each operation that makes a message also takes `pad` and `suite`. In those operations
//! `sender`, `new`, `outer` and `via` are identifiers of ours with their `seeds`, and
//! `receiver` and `first` are the keys of theirs. `local` of the two operations that receive
//! is the identifier of ours the message is to, with its `private`. `local`, `remote` and
//! `via` of `tsp.table.state` and of the two operations that set a route are identifiers as
//! text, and so are `their_new`, `next` and each entry of `hops`, `ours` and `reply_path`. An invite
//! introduces a `did:peer:4` that the other side has not seen by its long form: `sender` then
//! has the long form as its `vid`, and so has `new` of `tsp.table.invite_nested` and
//! `tsp.table.accept_nested`. `written` of `tsp.table.refer` is the long form of `new`.
//!
//! `state` is `none`, `invited` (our invite is out), `received` (theirs waits for an answer)
//! or `both`. `sends` is whether a message of ours may go to them. `path` is how the
//! messages of the pair travel where they do not go straight: `nested` inside the
//! relationship of `inside_local` and `inside_remote`, `routed` from `via` over `hops`, or
//! `reply`, the `hops` their invite asked for its answer over.
//!
//! An event is what a message that was taken is, under `event`, and what it changed:
//!
//! | `event` | holds | and then |
//! |---|---|---|
//! | `application`, `control` | `body` | |
//! | `invited` | `digest`, `reply_path` | `tsp.table.accept` or `tsp.table.decline` answers it |
//! | `invite_ignored` | `digest` | nothing changed |
//! | `accepted` | `digest`, `reply_digest` | the relationship stands in both directions |
//! | `ended` | `answer`, where a decline is due in answer | `tsp.decline` makes that decline by its digest |
//! | `referred` | `digest`, `new`, `written`, `reply_path` | `tsp.table.accept_referral`, with the keys read from `written`, or `tsp.table.decline_referral` |
//! | `nested_invited` | `digest`, `new` | `tsp.table.accept_nested` or `tsp.table.decline_referral` |
//! | `nested` | `nested`, `sender`, `receiver`, `inside_local`, `inside_remote` | `tsp.table.receive_nested` takes the message inside, with its sender's keys |
//! | `forward` | `next`, `hops`, `inner` | `tsp.table.forward` makes the message for the next hop |
//! | `padding` | | it is discarded |
//!
//! A message that the table does not take is refused with the reason, and the table is left
//! as it was. The message inside a nested message waits in the table under the number
//! `nested` until `tsp.table.receive_nested` takes it or `tsp.table.forget` drops it; a
//! refusal leaves it waiting. A table holds 1,024 of them, and forgets the oldest for one
//! more. `local` of `tsp.table.receive_nested` is left out for the invite of a nested
//! relationship, which names no receiver.
//!
//! `records` is the whole of a table as JSON: `states`, `waiting` (referrals and invites of
//! nested relationships that wait for an answer) and `paths`. `tsp.table.open` reads what
//! `tsp.table.export` wrote, so a host keeps its relationships past the life of the program.
//! The records hold no key. Nested messages that wait are not in them.

#![forbid(unsafe_code)]

use openkeri::wipe;
use openkeri::{Error, Result};
use serde_json::{json, Map, Value};

mod tsp;
#[cfg(feature = "wasm")]
pub mod wasm;
mod webs;

pub(crate) type Args = Map<String, Value>;

pub(crate) fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Error(message.into()))
}

pub(crate) fn text(args: &Args, name: &str) -> Result<String> {
    match args.get(name) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => err(format!("the argument '{name}' is missing or is not text")),
    }
}

pub(crate) fn optional_text(args: &Args, name: &str) -> Result<Option<String>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => text(args, name).map(Some),
    }
}

pub(crate) fn texts(args: &Args, name: &str) -> Result<Vec<String>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => err(format!(
                    "the argument '{name}' holds an entry that is not text"
                )),
            })
            .collect(),
        _ => err(format!("the argument '{name}' is not a list")),
    }
}

/// Bytes as the interface gives them: text where they are UTF-8, and otherwise a map with the
/// bytes in URL-safe Base64 without padding under `bytes`.
pub(crate) fn given(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => Value::String(text.to_string()),
        Err(_) => json!({ "bytes": openkeri::cesr::b64_encode(bytes) }),
    }
}

/// Bytes from a value in either form [`given`] writes.
pub(crate) fn bytes_of(value: &Value, name: &str) -> Result<Vec<u8>> {
    match value {
        Value::String(text) => Ok(text.clone().into_bytes()),
        Value::Object(map) if map.len() == 1 => match map.get("bytes") {
            Some(Value::String(b64)) => openkeri::cesr::b64_decode(b64),
            _ => err(format!(
                "the argument '{name}' is a map, and holds no 'bytes' in Base64"
            )),
        },
        _ => err(format!(
            "the argument '{name}' is neither text nor a map with 'bytes'"
        )),
    }
}

pub(crate) fn bytes(args: &Args, name: &str) -> Result<Vec<u8>> {
    match args.get(name) {
        Some(value) => bytes_of(value, name),
        None => err(format!("the argument '{name}' is missing")),
    }
}

pub(crate) fn optional_bytes(args: &Args, name: &str) -> Result<Option<Vec<u8>>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => bytes_of(value, name).map(Some),
    }
}

pub(crate) fn bytes_list(args: &Args, name: &str) -> Result<Vec<Vec<u8>>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => items.iter().map(|v| bytes_of(v, name)).collect(),
        _ => err(format!("the argument '{name}' is not a list")),
    }
}

/// One operation over JSON: see the tables here and in [`openkeri::api`]. Every text of the
/// arguments and of the answer that is held in this crate is wiped before it returns; the text
/// handed in and the text handed back are the caller's.
pub fn call(operation: &str, arguments: &str) -> String {
    let family = operation.split_once('.').map(|(family, _)| family);
    if !matches!(family, Some("webs" | "tsp")) {
        return openkeri::api::call(operation, arguments);
    }
    // A refusal says where the text goes wrong and not what is there, as `openkeri` does.
    let args = serde_json::from_str::<Args>(arguments)
        .map(|args| wipe::Json(Value::Object(args)))
        .or_else(|e| {
            err(format!(
                "the arguments are not a JSON map: line {}, column {}",
                e.line(),
                e.column()
            ))
        });
    let answer = args.and_then(|args| {
        let map = args.as_object().expect("parsed as a map");
        match family {
            Some("tsp") => tsp::run(operation, map),
            _ => webs::run(operation, map),
        }
    });
    let value = wipe::Json(match answer {
        Ok(Value::Object(mut map)) => {
            map.insert("ok".into(), Value::Bool(true));
            Value::Object(map)
        }
        Ok(other) => json!({ "ok": true, "value": other }),
        Err(e) => json!({ "ok": false, "error": e.0 }),
    });
    std::mem::take(&mut *wipe::json(&value))
}
