//! The operations of did:webs, from `openkeri_webs`.

use openkeri::notice::Notice;
use openkeri::Result;
use openkeri_webs::{aliases, stream, Asked, Controller, Did, Elsewhere, Held, KeyFormat};
use serde_json::{json, Value};

use crate::{bytes, bytes_list, err, given, optional_bytes, optional_text, text, texts, Args};

/// An identifier taken apart, with what was asked of it.
fn described(did: &Did, version: Option<u128>, keys: KeyFormat) -> Value {
    json!({
        "did": did.as_str(),
        "host": did.host(),
        "port": did.port(),
        "path": did.path(),
        "aid": did.aid(),
        "web": did.web(),
        "keri": did.keri(),
        "document_url": did.document_url(),
        "stream_url": did.stream_url(),
        "version": version.map(openkeri_webs::sn_text),
        "keys": keys.name(),
    })
}

/// The port of `webs.did`, where one is given.
fn port(args: &Args) -> Result<Option<u16>> {
    match args.get("port") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64().map(u16::try_from) {
            Some(Ok(port)) => Ok(Some(port)),
            _ => err("the argument 'port' is not a port: a whole number up to 65535"),
        },
    }
}

/// What the controller holds, read and verified as a resolver reads a `keri.cesr`: `stream`,
/// and after it each of `credentials`. With `upto`, as the identifier stood at that key event.
fn held(args: &Args, aid: &str, upto: Option<u128>) -> Result<stream::Verified> {
    let mut all = bytes(args, "stream")?;
    for credential in bytes_list(args, "credentials")? {
        all.extend(credential);
    }
    stream::read(&all, aid, upto)
}

fn document(args: &Args, name: &str) -> Result<Value> {
    match args.get(name) {
        Some(document @ Value::Object(_)) => Ok(document.clone()),
        _ => err(format!("the argument '{name}' is missing or is not a map")),
    }
}

pub(crate) fn run(operation: &str, args: &Args) -> Result<Value> {
    match operation {
        "webs.parse" => match optional_text(args, "url")? {
            Some(url) if args.contains_key("did") => {
                let _ = url;
                err("an identifier is read from 'did' or from 'url', and both are given")
            }
            Some(url) => Ok(described(
                &Did::of_document_url(&url)?,
                None,
                KeyFormat::default(),
            )),
            None => {
                let asked = Asked::parse(&text(args, "did")?)?;
                Ok(described(&asked.did, asked.version, asked.keys))
            }
        },
        "webs.did" => {
            let path = texts(args, "path")?;
            let path: Vec<&str> = path.iter().map(String::as_str).collect();
            let did = Did::new(
                &text(args, "host")?,
                port(args)?,
                &path,
                &text(args, "aid")?,
            )?;
            Ok(described(&did, None, KeyFormat::default()))
        }
        "webs.schema" => Ok(json!({
            "schema": aliases::schema(),
            "said": aliases::SCHEMA,
            "rules": aliases::rules(),
        })),
        "webs.designate" => {
            let made = aliases::designate(
                &text(args, "issuer")?,
                &text(args, "registry")?,
                &texts(args, "ids")?,
                &text(args, "dt")?,
            )?;
            Ok(json!({ "credential": given(&made.raw), "said": made.said() }))
        }
        "webs.designated" => {
            let aid = text(args, "aid")?;
            let verified = held(args, &aid, None)?;
            let ids = aliases::designated(
                &aid,
                &verified.credentials,
                &verified.log,
                &verified.registries,
            )?;
            Ok(json!({ "ids": ids }))
        }
        "webs.document" => {
            let asked = Asked::parse(&text(args, "did")?)?;
            let aid = asked.did.aid();
            let verified = held(args, aid, asked.version)?;
            let ids = aliases::designated(
                aid,
                &verified.credentials,
                &verified.log,
                &verified.registries,
            )?;
            let oobi = optional_text(args, "delegator_oobi")?;
            let held = Held {
                log: &verified.log,
                endpoints: &verified.endpoints,
                aliases: &ids,
                delegator_oobi: oobi.as_deref(),
            };
            let derived = openkeri_webs::document(&asked.did, &held, asked.version, asked.keys)?;
            Ok(json!({
                "document": derived.document,
                "metadata": derived.metadata.to_json(),
            }))
        }
        "webs.publish" => {
            let did = Did::parse(&text(args, "did")?)?;
            let verified = held(args, did.aid(), None)?;
            let oobi = optional_text(args, "delegator_oobi")?;
            let controller = Controller {
                log: &verified.log,
                endpoints: &verified.endpoints,
                registries: &verified.registries,
                credentials: &verified.credentials,
                delegator_oobi: oobi.as_deref(),
            };
            let files = openkeri_webs::publish(&did, &controller)?;
            Ok(json!({
                "did_json": given(&files.did_json),
                "keri_cesr": given(&files.keri_cesr),
                "document": files.derived.document,
                "metadata": files.derived.metadata.to_json(),
            }))
        }
        "webs.resolve" => {
            let (did_json, keri_cesr) = (
                optional_bytes(args, "did_json")?,
                optional_bytes(args, "keri_cesr")?,
            );
            let streams = bytes_list(args, "streams")?;
            let streams: Vec<&[u8]> = streams.iter().map(Vec::as_slice).collect();
            let notices = match args.get("notices") {
                None | Some(Value::Null) => vec![],
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| match item {
                        Value::Object(sad) => Notice::from_sad(sad),
                        _ => err("the argument 'notices' holds an entry that is not a map"),
                    })
                    .collect::<Result<_>>()?,
                _ => return err("the argument 'notices' is not a list"),
            };
            let elsewhere = Elsewhere {
                streams: &streams,
                notices: &notices,
            };
            let resolution = openkeri_webs::resolve_with(
                &text(args, "did")?,
                did_json.as_deref(),
                keri_cesr.as_deref(),
                &elsewhere,
            );
            Ok(json!({
                "resolved": resolution.error.is_none(),
                "resolution": resolution.to_json(),
            }))
        }
        "webs.to_web" => {
            Ok(json!({ "document": openkeri_webs::to_web(&document(args, "document")?)? }))
        }
        "webs.to_webs" => {
            Ok(json!({ "document": openkeri_webs::to_webs(&document(args, "document")?)? }))
        }
        other => err(format!("'{other}' is not an operation of this crate")),
    }
}
