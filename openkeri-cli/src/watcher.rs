//! `openkeri watcher` and `openkeri duplicity`: watchers keep the first version they see of
//! each log they follow. A controller that asks several and finds they hold what it holds
//! knows it was not shown a log made for it alone. Evidence of duplicity is two valid versions
//! of one event; anyone who takes both in finds the fork without trusting whoever gave it.

use clap::{Args, Subcommand};
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::endpoint::hand_to;
use crate::id::{endorse, own_pre, resolve};
use crate::keeper::{open_to_read, open_with_keys};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, OOBI, WATCHER};
use crate::witness::place;
use crate::{fail, net, Global, Result};

#[derive(Subcommand)]
pub enum Watcher {
    /// Ask a watcher to watch an identifier: one of the controller's own signs the request,
    /// and the watcher is given it with the signer's log.
    Add(Add),
    /// Ask watchers what they hold of an identifier's log, and compare it with the
    /// controller's. Needs no passcode.
    Ask(Ask),
}

#[derive(Args)]
pub struct Add {
    /// The controller's own identifier that signs the request: its alias or prefix.
    name: String,
    /// The watcher: its alias or prefix. Resolve its introduction first.
    #[arg(long)]
    watcher: String,
    /// The identifier to watch: an alias or a prefix. Without it, the one that signs.
    #[arg(long)]
    watch: Option<String>,
    /// Ask the watcher to stop watching instead.
    #[arg(long)]
    remove: bool,
}

#[derive(Args)]
pub struct Ask {
    /// The identifier: an alias or a prefix.
    name: String,
    /// A watcher to ask. Repeat for more than one. Without it, every watcher asked to watch the
    /// identifier.
    #[arg(long = "watcher", value_name = "W")]
    watchers: Vec<String>,
    /// How many watchers must hold what the controller holds. Without it, all of those asked.
    #[arg(long)]
    quorum: Option<usize>,
}

#[derive(Subcommand)]
pub enum Duplicity {
    /// Show the evidence of duplicity held against an identifier, after taking in what the
    /// watchers named hold as evidence. Needs no passcode.
    Show(Show),
}

#[derive(Args)]
pub struct Show {
    /// The identifier: an alias or a prefix.
    name: String,
    /// A watcher to ask for its evidence. Repeat for more than one.
    #[arg(long = "watcher", value_name = "W")]
    watchers: Vec<String>,
}

pub fn run(command: Watcher, global: &Global) -> Result<()> {
    match command {
        Watcher::Add(c) => add(c, global),
        Watcher::Ask(c) => ask(c, global),
    }
}

pub fn run_duplicity(command: Duplicity, global: &Global) -> Result<()> {
    match command {
        Duplicity::Show(c) => show(c, global),
    }
}

/// The introduction a watcher follows an identifier by: the one it was resolved from, or else
/// one of its witnesses.
fn introduction(session: &Session, oid: &str) -> Result<Option<String>> {
    if let Some(url) = session.file().get(OOBI, oid.as_bytes())? {
        return Ok(Some(String::from_utf8_lossy(&url).into_owned()));
    }
    let found = session.call("party.endpoints", json!({ "cid": oid, "role": "witness" }))?;
    Ok(found["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| matches!(e["scheme"].as_str(), Some("http" | "https")))
        .map(|e| {
            let base = e["url"].as_str().unwrap_or_default().trim_end_matches('/');
            format!("{base}/oobi/{oid}/witness/{}", plain(&e["eid"]))
        }))
}

fn add(c: Add, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.name)?;
    let watcher = resolve(session.file(), &c.watcher)?;
    let oid = match &c.watch {
        Some(name) => resolve(session.file(), name)?,
        None => pre.clone(),
    };
    let oobi = introduction(&session, &oid)?;
    let action = if c.remove { "cut" } else { "add" };
    let mut a = json!({ "cid": pre, "oid": oid });
    if let Some(url) = &oobi {
        a["oobi"] = json!(url);
    } else if !c.remove {
        return fail(format!(
            "no introduction of {oid} is known for the watcher to follow: resolve one first"
        ));
    }
    let reply = party::call(
        "routed.reply",
        json!({
            "sender": pre, "dt": openkeri_net::now(),
            "route": format!("/watcher/{watcher}/{action}"), "a": a,
        }),
    )?;
    let message = endorse(&session, &pre, &reply["message"])?;
    let given = hand_to(&session, &watcher, &pre, &message)?;
    if !given {
        return fail(format!(
            "the watcher {watcher} was not reached: resolve its introduction, or try again"
        ));
    }
    let key = format!("{oid} {watcher}");
    match c.remove {
        true => session.remove(WATCHER, &key),
        false => session.put(WATCHER, &key, &pre),
    }
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("watcher".into(), json!(watcher));
    answer.insert("watch".into(), json!(oid));
    answer.insert("oobi".into(), json!(oobi));
    answer.insert("watching".into(), json!(!c.remove));
    print(global.json, answer, |a| {
        lines(&[
            ("watcher", plain(&a["watcher"])),
            ("watches", plain(&a["watch"])),
            ("by way of", plain(&a["oobi"])),
            (
                "asked to",
                match a["watching"] == true {
                    true => "watch".into(),
                    false => "stop".into(),
                },
            ),
        ])
    });
    Ok(())
}

/// The watchers asked to watch an identifier.
fn watchers_of(session: &Session, oid: &str) -> Result<Vec<String>> {
    let prefix = format!("{oid} ");
    Ok(session
        .file()
        .range(WATCHER, prefix.as_bytes())?
        .into_iter()
        .map(|(k, _)| String::from_utf8_lossy(&k).into_owned())
        .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
        .collect())
}

/// The watchers named, or every watcher asked to watch the identifier.
fn chosen(session: &Session, pre: &str, named: &[String]) -> Result<Vec<String>> {
    let watchers = match named.is_empty() {
        true => watchers_of(session, pre)?,
        false => named
            .iter()
            .map(|n| resolve(session.file(), n))
            .collect::<Result<_>>()?,
    };
    if watchers.is_empty() {
        return fail(format!(
            "no watcher was asked to watch {pre}: name one with --watcher"
        ));
    }
    Ok(watchers)
}

/// The key state notice a stream gives of an identifier, taken in by a party of its own so
/// that nothing reaches the controller's records.
fn notice_of(stream: &Value, pre: &str) -> Result<Option<Value>> {
    let opened = party::call("party.open", json!({}))?;
    let handle = opened["party"].clone();
    let notice = (|| {
        party::call("party.take", json!({ "party": handle, "stream": stream }))?;
        match party::call(
            "party.notice",
            json!({ "party": handle, "pre": pre, "dt": openkeri_net::now() }),
        ) {
            Ok(notice) => Ok(Some(notice["notice"].clone())),
            Err(_) => Ok(None),
        }
    })();
    let _ = party::call("party.close", json!({ "party": handle }));
    notice
}

fn ask(c: Ask, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let watchers = chosen(&session, &pre, &c.watchers)?;
    let quorum = c.quorum.unwrap_or(watchers.len());
    let mut answers = Vec::new();
    for watcher in &watchers {
        let standing = match place(&session, watcher)? {
            None => json!({ "watcher": watcher, "standing": "unreached" }),
            Some(url) => {
                let base = url.trim_end_matches('/');
                match net::get(&format!("{base}/query?typ=kel&pre={pre}")) {
                    Ok(got) if got["status"] == 200 => match notice_of(&got["body"], &pre)? {
                        Some(notice) => {
                            let compared =
                                session.call("party.compare", json!({ "notice": notice }))?;
                            json!({
                                "watcher": watcher, "standing": compared["standing"],
                                "sn": notice["s"], "said": notice["d"],
                            })
                        }
                        None => json!({ "watcher": watcher, "standing": "unknown" }),
                    },
                    Ok(_) => json!({ "watcher": watcher, "standing": "unknown" }),
                    Err(_) => json!({ "watcher": watcher, "standing": "unreached" }),
                }
            }
        };
        answers.push(standing);
    }
    let count = |s: &str| answers.iter().filter(|a| a["standing"] == s).count();
    let agreement = match (count("conflicts"), count("same")) {
        (n, _) if n > 0 => "conflict",
        (_, same) if same >= quorum => "agreed",
        _ => "short",
    };
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("quorum".into(), json!(quorum));
    answer.insert("agreement".into(), json!(agreement));
    answer.insert("watchers".into(), Value::Array(answers));
    print(global.json, answer, |a| {
        let mut out = String::new();
        for w in a["watchers"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "{}  {}{}\n",
                plain(&w["watcher"]),
                plain(&w["standing"]),
                match w.get("sn") {
                    Some(sn) => format!(" (sn {})", plain(sn)),
                    None => String::new(),
                }
            ));
        }
        out.push_str(&format!(
            "agreement: {} ({} of {} needed hold the same)\n",
            plain(&a["agreement"]),
            count_same(a),
            plain(&a["quorum"])
        ));
        out
    });
    Ok(())
}

fn count_same(a: &Map<String, Value>) -> usize {
    a["watchers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["standing"] == "same")
        .count()
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let mut asked = Vec::new();
    for name in &c.watchers {
        let watcher = resolve(session.file(), name)?;
        let reached = match place(&session, &watcher)? {
            Some(url) => {
                let base = url.trim_end_matches('/');
                match net::get(&format!("{base}/duplicity?pre={pre}")) {
                    Ok(got) if got["status"] == 200 => {
                        session.call("party.take", json!({ "stream": got["body"] }))?;
                        "evidence taken in"
                    }
                    Ok(got) if got["status"] == 204 => "holds none",
                    Ok(_) => "refused",
                    Err(_) => "unreached",
                }
            }
            None => "unreached",
        };
        asked.push(json!({ "watcher": watcher, "answer": reached }));
    }
    let examined = session.call("party.examine", json!({ "pre": pre }))?;
    let held = session.call("party.state", json!({ "pre": pre }))?;
    session.commit()?;
    let evidence: Vec<Value> = examined["evidence"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| json!({ "sn": e["sn"], "held": e["held"], "other": e["other"] }))
        .collect();
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert(
        "duplicitous".into(),
        json!(!evidence.is_empty() || held["identifier"]["duplicitous"] == true),
    );
    answer.insert("forks".into(), held["identifier"]["forks"].clone());
    answer.insert("evidence".into(), Value::Array(evidence));
    answer.insert("watchers".into(), Value::Array(asked));
    print(global.json, answer, |a| {
        let mut out = String::new();
        for w in a["watchers"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "{}  {}\n",
                plain(&w["watcher"]),
                plain(&w["answer"])
            ));
        }
        let evidence = a["evidence"].as_array().cloned().unwrap_or_default();
        match evidence.is_empty() && a["duplicitous"] != true {
            true => out.push_str("no evidence of duplicity is held\n"),
            false => {
                out.push_str("duplicitous: two valid versions of an event are held\n");
                for e in evidence {
                    out.push_str(&format!("  at sn {}\n", plain(&e["sn"])));
                }
            }
        }
        out
    });
    Ok(())
}
