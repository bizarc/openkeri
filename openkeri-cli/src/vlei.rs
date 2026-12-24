//! `vlei`: whether a credential is a valid vLEI, by the rules of `openkeri-vlei`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use openkeri::acdc::Credential;
use openkeri::cesr::b64_decode;
use openkeri::kel::Log;
use openkeri::store::{Change, Memory, Store};
use openkeri::verify::Held;
use openkeri::{registry, tel};
use openkeri_vlei::{judge, KeyRules, Kind, MaxAge, Policy, Root, Verdict};
use serde_json::{json, Map, Value};

use crate::credential::{credentials_in, own_registries, read_export, record, trusted};
use crate::keeper::open_to_read;
use crate::log::given;
use crate::out::{lines, plain, print};
use crate::party::{Session, CREDENTIAL};
use crate::{fail, Global, Result};

/// vLEI credentials, held to GLEIF's governance framework.
#[derive(Subcommand)]
pub enum Vlei {
    /// Decide whether a credential held, or the last one of a chain in a stream, is a valid
    /// vLEI under the root you name, and say why or why not. Holds nothing new.
    Verify(Box<Verify>),
}

#[derive(Args)]
pub struct Verify {
    /// A credential's digest, held; or a file with a stream, `-` for standard input.
    credential: String,
    /// GLEIF's root identifier: the identifier, or its alias or contact name. The command knows
    /// no root of its own.
    #[arg(long, value_name = "ID")]
    root: String,
    /// The external identifier the root delegates to issue QVI credentials (the GEDA). Repeat it
    /// to name several.
    #[arg(long, value_name = "ID", required = true)]
    external: Vec<String>,
    /// Accept this type only: qvi, le, oor-auth, oor, ecr-auth or ecr. Repeat it for several.
    #[arg(long, value_name = "TYPE")]
    accept: Vec<Kind>,
    /// Accept this role only, letter for letter. Repeat it for several.
    #[arg(long, value_name = "ROLE")]
    role: Vec<String>,
    /// Accept this LEI only. Repeat it for several.
    #[arg(long, value_name = "LEI")]
    lei: Vec<String>,
    /// Refuse where the state of a registry in the chain is older than this many seconds.
    #[arg(long, value_name = "SECONDS", requires = "asked")]
    max_age: Option<u64>,
    /// When you last asked for the state of the registries of others: an ISO 8601 date and time.
    /// The store does not record it.
    #[arg(long, value_name = "TIME")]
    asked: Option<String>,
    /// Report a broken rule on how the issuers keep their keys, and do not refuse for it.
    #[arg(long)]
    report_key_rules: bool,
}

pub fn run(command: Vlei, global: &Global) -> Result<()> {
    match command {
        Vlei::Verify(c) => verify(*c, global),
    }
}

/// What the party holds, opened again as the state machines `judge` reads.
struct Opened {
    log: Log,
    registries: tel::Registries,
    states: registry::Registries,
    credentials: BTreeMap<String, Credential>,
}

impl Opened {
    /// Every event is verified again as it is read. The session holds no keeper, so the export
    /// holds no key.
    fn of(session: &Session) -> Result<Self> {
        let exported = session.call("party.export", json!({}))?;
        let mut scopes: BTreeMap<&str, Memory> = BTreeMap::new();
        let mut credentials = BTreeMap::new();
        for (table, held) in exported["records"].as_object().into_iter().flatten() {
            let mut puts = Vec::new();
            for entry in held.as_array().into_iter().flatten() {
                let part = |n: usize| b64_decode(entry[n].as_str().unwrap_or_default());
                puts.push((part(0)?, part(1)?));
            }
            if table == "api/credential" {
                for (_, raw) in &puts {
                    let credential = Credential::from_bytes(raw)?;
                    credentials.insert(credential.said().to_string(), credential);
                }
            }
            let Some((scope, name)) = table.split_once('/') else {
                continue;
            };
            let puts: Vec<Change> = puts
                .into_iter()
                .map(|(key, value)| Change::put(name, key, value))
                .collect();
            scopes.entry(scope).or_default().apply(&puts)?;
        }
        let mut scope = |name: &str| scopes.remove(name).unwrap_or_default();
        let log = Log::open(&scope("log"))?;
        Ok(Self {
            registries: tel::Registries::open(&scope("tel"), &log)?,
            states: registry::Registries::open(&scope("registry"), &log)?,
            log,
            credentials,
        })
    }
}

/// The one credential of a stream that no other in it names by an edge: the one the chain is for.
fn last_of(stream: &[u8]) -> Result<String> {
    let found = credentials_in(stream)?;
    let named: Vec<String> = found
        .iter()
        .flat_map(|signed| signed.credential.edges())
        .map(|edge| edge.said)
        .collect();
    let last: Vec<&str> = found
        .iter()
        .map(|signed| signed.credential.said())
        .filter(|said| !named.iter().any(|n| n == said))
        .collect();
    match last.as_slice() {
        [one] => Ok(one.to_string()),
        [] => fail("the stream holds no credential"),
        several => fail(format!(
            "the stream holds {} credentials that no other names: {}. Take it in with 'credential import', and name one",
            several.len(),
            several.join(" ")
        )),
    }
}

fn verify(c: Verify, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let names = |given: &[String]| trusted(&session, given).map(Option::unwrap_or_default);
    let some = |given: Vec<String>| (!given.is_empty()).then_some(given);
    let policy = Policy {
        types: (!c.accept.is_empty()).then_some(c.accept),
        roles: some(c.role),
        leis: some(c.lei),
        max_age: c.max_age.map(|seconds| MaxAge {
            seconds,
            now: openkeri_net::now(),
        }),
        key_rules: match c.report_key_rules {
            true => KeyRules::Reported,
            false => KeyRules::Enforced,
        },
        ..Policy::new(vec![Root {
            root: names(std::slice::from_ref(&c.root))?.concat(),
            external: names(&c.external)?,
        }])
    };
    if let Some(time) = &c.asked {
        openkeri::cesr::instant(time)?;
    }

    let path = PathBuf::from(&c.credential);
    let said = match record(&session, CREDENTIAL, &c.credential)? {
        Some(_) => c.credential.clone(),
        None if c.credential == "-" || path.exists() => {
            let (stream, set) = read_export(&path)?;
            if set.is_some() {
                return fail("a copy of a set issued in bulk is no vLEI");
            }
            let said = last_of(&stream)?;
            // Taken into this session only: nothing is written.
            session.call("party.take", json!({ "stream": given(&stream) }))?;
            said
        }
        None => {
            return fail(format!(
                "no credential {} is held, and no such file",
                c.credential
            ))
        }
    };

    let opened = Opened::of(&session)?;
    let Some(credential) = opened.credentials.get(&said) else {
        return fail(format!("the credential {said} was not taken in"));
    };
    let own = own_registries(&session)?;
    let asked = |registry: &str| match own.get(registry).and_then(Value::as_str) {
        Some(now) => Some(now.to_string()),
        None => c.asked.clone(),
    };
    let verdict = judge(
        credential,
        &Held {
            log: &opened.log,
            registries: &opened.registries,
            states: &opened.states,
            credentials: &|said| opened.credentials.get(said).cloned(),
            schemas: None,
        },
        &policy,
        Some(&asked),
    );
    let Value::Object(answer) = verdict.to_json() else {
        return fail("the verdict is not a map");
    };
    print(global.json, answer, |a| told(a, &verdict));
    match verdict.ok {
        true => Ok(()),
        false => fail(format!("the credential {said} is not a valid vLEI here")),
    }
}

fn told(a: &Map<String, Value>, verdict: &Verdict) -> String {
    let mut rows = vec![
        ("credential", plain(&a["credential"])),
        ("valid vLEI", if verdict.ok { "yes" } else { "no" }.into()),
    ];
    if a["facts"].is_object() {
        for name in ["type", "lei", "role", "holder", "qvi", "external", "root"] {
            if !a["facts"][name].is_null() {
                rows.push((name, plain(&a["facts"][name])));
            }
        }
    }
    rows.push(("as of", plain(&a["state_as_of"]).replace("none", "unknown")));
    let mut out = lines(&rows);
    for check in &verdict.checks {
        let word = check.outcome.name();
        if matches!(word, "failed" | "reported") {
            out.push_str(&format!(
                "{word:10}  {}: {}\n{:10}  {} ({}), in {}\n",
                check.rule,
                check.detail,
                "",
                check.rule.asks(),
                check.rule.source(),
                check.credential,
            ));
        }
    }
    for what in &verdict.unchecked {
        out.push_str(&format!("unchecked   {what}\n"));
    }
    out
}
