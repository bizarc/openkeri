//! `openkeri log`: key event logs as streams. A log goes out with the signatures and receipts
//! the controller holds for each event, and comes in through the checks every arriving event
//! goes through.

use std::io::{Read, Write};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::id::resolve;
use crate::keeper::open_to_read;
use crate::out::{plain, print};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Log {
    /// Write an identifier's log as a stream: every event with its signatures and the
    /// receipts held, in the order they were first seen. Needs no passcode.
    Export(Export),
    /// Take in a stream of key events and receipts, from a file or "-" for standard input.
    /// Each event is verified as any arriving event is; one that waits, for an earlier event
    /// or for receipts, is held until it can be checked. Needs no passcode.
    Import(Import),
}

#[derive(Args)]
pub struct Export {
    /// The identifier's alias or prefix.
    name: String,
    /// The file to write. Without it, standard output.
    #[arg(long, short)]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct Import {
    /// The stream: a file, or "-" for standard input.
    file: PathBuf,
}

pub fn run(command: Log, global: &Global) -> Result<()> {
    match command {
        Log::Export(c) => export(c, global),
        Log::Import(c) => import(c, global),
    }
}

/// The bytes the interface gives: text, or `{"bytes": ...}` in Base64.
pub fn bytes_of(given: &Value) -> Result<Vec<u8>> {
    match given {
        Value::String(text) => Ok(text.clone().into_bytes()),
        Value::Object(map) => openkeri::cesr::b64_decode(map["bytes"].as_str().unwrap_or_default()),
        _ => fail("the interface gave no stream"),
    }
}

/// Bytes as the interface takes them.
pub fn given(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => json!(text),
        Err(_) => json!({ "bytes": openkeri::cesr::b64_encode(bytes) }),
    }
}

fn export(c: Export, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let stream = bytes_of(&log["stream"])?;
    match (&c.out, global.json) {
        (Some(path), _) => std::fs::write(path, &stream)
            .or_else(|e| fail(format!("could not write {}: {e}", path.display())))?,
        (None, false) => std::io::stdout()
            .write_all(&stream)
            .or_else(|e| fail(format!("could not write the stream: {e}")))?,
        (None, true) => {}
    }
    if global.json {
        let mut answer = Map::new();
        answer.insert("pre".into(), json!(pre));
        answer.insert("stream".into(), log["stream"].clone());
        print(true, answer, |_| String::new());
    }
    Ok(())
}

fn import(c: Import, global: &Global) -> Result<()> {
    let mut stream = Vec::new();
    let read = match c.file.as_os_str() == "-" {
        true => std::io::stdin().read_to_end(&mut stream),
        false => std::fs::File::open(&c.file).and_then(|mut f| f.read_to_end(&mut stream)),
    };
    read.or_else(|e| fail(format!("could not read {}: {e}", c.file.display())))?;
    let session = open_to_read(global)?;
    let taken = session.call("party.take", json!({ "stream": given(&stream) }))?;
    session.commit()?;
    print(global.json, taken, taken_lines);
    Ok(())
}

/// One line for each message a stream brought: what became of it.
pub fn taken_lines(a: &Map<String, Value>) -> String {
    let mut out = String::new();
    for (list, default) in [("taken", ""), ("released", ""), ("refused", "refused")] {
        for m in a[list].as_array().into_iter().flatten() {
            let outcome = m["outcome"].as_str().unwrap_or(default);
            out.push_str(&format!(
                "{:<10} {:<4} {}",
                outcome,
                plain(&m["message"]["type"]),
                plain(&m["message"]["said"])
            ));
            for why in ["why", "reason"] {
                if let Some(why) = m[why].as_str() {
                    out.push_str(&format!("  ({why})"));
                }
            }
            out.push('\n');
        }
    }
    out
}
