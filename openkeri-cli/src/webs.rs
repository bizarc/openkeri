//! `openkeri did webs`: an identifier as a `did:webs`.
//!
//! `alias` designates the places an identifier is published at, in a designated aliases
//! credential. `publish` writes the two files to serve at such a place, `did.json` and
//! `keri.cesr`. `resolve` fetches the two files of any `did:webs` over HTTPS, or reads them
//! from disk, and prints the result as DID Resolution writes it. Resolving needs no passcode
//! and no store.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use openkeri::event::Message;
use openkeri_webs::{aliases, stream, Controller, Resolution};
use serde_json::{json, Map, Value};

use crate::credential::{self, records, registry_stream, Issue};
use crate::id::{own_pre, Spreading};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::bytes_of;
use crate::out::{lines, plain, print};
use crate::party::{Session, CREDENTIAL};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Did {
    /// The `did:webs` method: an identifier published at a web address, with its document
    /// verified against its key event log.
    #[command(subcommand)]
    Webs(Webs),
}

#[derive(Subcommand)]
pub enum Webs {
    /// Designate the places an identifier is published at: issue a designated aliases
    /// credential that lists each `did:webs` with its `did:web` form.
    Alias(Alias),
    /// Write the two files of a designated `did:webs`, `did.json` and `keri.cesr`, to serve
    /// at its address. Run it again after each new event of the identifier.
    Publish(Publish),
    /// Resolve a `did:webs`: fetch its two files over HTTPS, verify them, and print the
    /// result as DID Resolution writes it. The command fails where the resolution fails.
    Resolve(Resolve),
}

#[derive(Args)]
pub struct Alias {
    /// The identifier: one of the controller's own.
    issuer: String,
    /// A `did:webs` of the identifier, as `did:webs:example.com:<prefix>`. Repeat it for
    /// each place. The `did:web` form of each is designated with it.
    #[arg(required = true)]
    dids: Vec<String>,
    /// The registry to issue from, by name or prefix: one with backers or without, not one
    /// of the ACDC specification's.
    #[arg(long)]
    registry: String,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Publish {
    /// The identifier: one of the controller's own.
    issuer: String,
    /// The `did:webs` to publish: one the identifier designated.
    did: String,
    /// The directory to write `did.json` and `keri.cesr` in. It is made where it is missing.
    #[arg(long)]
    out: PathBuf,
    /// For a delegated identifier: the introduction (OOBI) of its delegator, a URL. Without
    /// it the introduction is made from the first witness of the delegator whose signed
    /// location is held.
    #[arg(long, value_name = "URL")]
    delegator_oobi: Option<String>,
}

#[derive(Args)]
pub struct Resolve {
    /// The `did:webs`, with `?versionId=` and `transformKeys=` or without.
    did: String,
    /// Read `did.json` from this file and fetch nothing. Needs `--keri-cesr`.
    #[arg(long, value_name = "FILE", requires = "keri_cesr")]
    did_json: Option<PathBuf>,
    /// Read `keri.cesr` from this file and fetch nothing. Needs `--did-json`.
    #[arg(long, value_name = "FILE", requires = "did_json")]
    keri_cesr: Option<PathBuf>,
}

pub fn run(command: Did, global: &Global) -> Result<()> {
    match command {
        Did::Webs(Webs::Alias(c)) => alias(c, global),
        Did::Webs(Webs::Publish(c)) => publish(c, global),
        Did::Webs(Webs::Resolve(c)) => resolve(c, global),
    }
}

/// A `did:webs` of the identifier `pre`, read.
fn own_did(text: &str, pre: &str) -> Result<openkeri_webs::Did> {
    let did = openkeri_webs::Did::parse(text).or_else(|e| fail(e.to_string()))?;
    if did.aid() != pre {
        return fail(format!(
            "{text} is a did:webs of {}, not of {pre}",
            did.aid()
        ));
    }
    Ok(did)
}

fn alias(c: Alias, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.issuer)?;
    let mut ids: Vec<String> = Vec::new();
    for text in &c.dids {
        let did = own_did(text, &pre)?;
        for id in [did.to_string(), did.web()] {
            if ids.contains(&id) {
                return fail(format!("{id} is named twice"));
            }
            ids.push(id);
        }
    }
    // The schema of the method comes with the command: it is held from the first use on.
    let schema: Value = serde_json::from_str(aliases::schema())
        .or_else(|e| fail(format!("the designated aliases schema is not JSON: {e}")))?;
    let said = credential::hold_schema(&mut session, &schema)?;
    session.commit()?;
    let issue = Issue::of(
        &c.issuer,
        &c.registry,
        &said,
        &json!({ "ids": ids }),
        &aliases::rules(),
        c.spreading.wait,
    );
    credential::issue(issue, global)
}

/// The designated aliases credentials the identifier issued, as the command line keeps them.
fn designations(session: &Session, pre: &str) -> Result<Vec<Value>> {
    Ok(records(session, CREDENTIAL)?
        .into_iter()
        .map(|(_, kept)| kept)
        .filter(|kept| kept["schema"] == aliases::SCHEMA && kept["issuer"] == pre)
        .collect())
}

/// Everything the party holds that a `keri.cesr` of `pre` is made from, as one stream: the
/// logs of its delegators and its own, the replies behind its services, and each designated
/// aliases credential with its registry.
fn held_stream(session: &Session, pre: &str) -> Result<Vec<u8>> {
    let log_of = |pre: &str| bytes_of(&session.call("party.log", json!({ "pre": pre }))?["stream"]);
    let mut logs = vec![log_of(pre)?];
    let mut at = pre.to_string();
    let mut delegators: Vec<String> = Vec::new();
    // A delegated identifier names its delegator in its inception.
    while let Some(delegator) = delegator_of(logs.last().map(Vec::as_slice).unwrap_or(&[])) {
        if delegator == at || logs.len() > 16 {
            break;
        }
        logs.push(log_of(&delegator).or_else(|_| {
            fail(format!(
                "the log of the delegator {delegator} is not held: take it in with 'openkeri oobi resolve'"
            ))
        })?);
        delegators.push(delegator.clone());
        at = delegator;
    }
    let mut out: Vec<u8> = logs.into_iter().rev().flatten().collect();
    out.extend(bytes_of(
        &session.call("party.replies", json!({ "pre": pre }))?["stream"],
    )?);
    // The locations the delegator's witnesses signed: the delegator's service is made from
    // them where no introduction is given.
    if let Some(delegator) = delegators.first() {
        out.extend(bytes_of(
            &session.call("party.replies", json!({ "pre": delegator }))?["stream"],
        )?);
    }
    let mut registries: Vec<String> = Vec::new();
    for kept in designations(session, pre)? {
        let (registry, said) = (plain(&kept["registry"]), plain(&kept["said"]));
        if !registries.contains(&registry) {
            out.extend(registry_stream(session, &registry, None)?);
            registries.push(registry.clone());
        }
        out.extend(bytes_of(&kept["signed"])?);
        let _ = said;
    }
    Ok(out)
}

/// The delegator an inception names, where the log begins with a delegated inception.
fn delegator_of(log: &[u8]) -> Option<String> {
    let first = Message::parse_bytes(log).ok()?.into_iter().next()?;
    match first.event.ilk() {
        "dip" => Some(first.event.ked.get("di")?.as_str()?.to_string()),
        _ => None,
    }
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)
        .or_else(|e| fail(format!("could not write {}: {e}", path.display())))
}

fn publish(c: Publish, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = own_pre(&session, &c.issuer)?;
    let did = own_did(&c.did, &pre)?;
    if designations(&session, &pre)?.is_empty() {
        return fail(format!(
            "{pre} has designated no alias: designate {did} with 'openkeri did webs alias'"
        ));
    }
    // What is held is read as a resolver reads a stream, so that nothing is published that
    // does not verify. The files are then written from what was verified.
    let held = held_stream(&session, &pre)?;
    let verified = stream::read(&held, &pre, None).or_else(|e| fail(e.to_string()))?;
    let controller = Controller {
        log: &verified.log,
        endpoints: &verified.endpoints,
        registries: &verified.registries,
        credentials: &verified.credentials,
        delegator_oobi: c.delegator_oobi.as_deref(),
    };
    let files = openkeri_webs::publish(&did, &controller).or_else(|e| fail(e.to_string()))?;
    // Before anything is written: the two files resolve to the document they were made for.
    let check = openkeri_webs::resolve(did.as_str(), Some(&files.did_json), Some(&files.keri_cesr));
    if let Some((_, why)) = &check.error {
        return fail(format!("the files made do not resolve: {why}"));
    }
    std::fs::create_dir_all(&c.out)
        .or_else(|e| fail(format!("could not make {}: {e}", c.out.display())))?;
    let (document, stream) = (c.out.join("did.json"), c.out.join("keri.cesr"));
    // The stream first: a resolver that finds a new stream beside the old document refuses
    // both, and never takes an old stream for the new document.
    write(&stream, &files.keri_cesr)?;
    write(&document, &files.did_json)?;
    let mut answer = Map::new();
    answer.insert("did".into(), json!(did.as_str()));
    answer.insert(
        "version".into(),
        json!(files.derived.metadata.to_json()["versionId"]),
    );
    answer.insert("did_json".into(), json!(document.display().to_string()));
    answer.insert("keri_cesr".into(), json!(stream.display().to_string()));
    answer.insert("document_url".into(), json!(did.document_url()));
    answer.insert("stream_url".into(), json!(did.stream_url()));
    print(global.json, answer, |a| {
        lines(&[
            ("did", plain(&a["did"])),
            ("version", plain(&a["version"])),
            (
                "did.json",
                format!(
                    "{}  to serve at {}",
                    plain(&a["did_json"]),
                    plain(&a["document_url"])
                ),
            ),
            (
                "keri.cesr",
                format!(
                    "{}  to serve at {}",
                    plain(&a["keri_cesr"]),
                    plain(&a["stream_url"])
                ),
            ),
        ])
    });
    Ok(())
}

fn resolve(c: Resolve, global: &Global) -> Result<()> {
    let read = |path: &PathBuf| {
        std::fs::read(path).or_else(|e| fail(format!("could not read {}: {e}", path.display())))
    };
    let resolution: Resolution = match (&c.did_json, &c.keri_cesr) {
        (Some(did_json), Some(keri_cesr)) => {
            let (did_json, keri_cesr) = (read(did_json)?, read(keri_cesr)?);
            openkeri_webs::resolve(&c.did, Some(&did_json), Some(&keri_cesr))
        }
        _ => crate::net::block(openkeri_webs_net::Resolver::new().resolve(&c.did))?,
    };
    let result = resolution.to_json();
    if let Some((fault, why)) = &resolution.error {
        return fail(format!(
            "{} did not resolve: {}: {why}",
            c.did,
            fault.name()
        ));
    }
    let mut answer = Map::new();
    answer.insert("resolution".into(), result);
    print(global.json, answer, |a| {
        serde_json::to_string_pretty(&a["resolution"]).unwrap_or_default()
    });
    Ok(())
}
