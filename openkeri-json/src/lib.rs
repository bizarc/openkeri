//! `openkeri` and its sibling crates as one function over JSON, for a host that is not Rust:
//! [`call`] takes the name of an operation and its arguments, and answers `{"ok":true,...}` or
//! `{"ok":false,"error":"..."}`.
//!
//! The operations are those of [`openkeri::api`], and the ones listed here, which are made
//! from the sibling crates. An operation whose name starts with `webs.` is answered here; every
//! other is given to [`openkeri::api::call`] as it came. The C library of `openkeri-c` and the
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

#![forbid(unsafe_code)]

use openkeri::wipe;
use openkeri::{Error, Result};
use serde_json::{json, Map, Value};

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
    if !matches!(operation.split_once('.'), Some(("webs", _))) {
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
        webs::run(operation, map)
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
