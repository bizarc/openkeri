//! `openkeri stream`: CESR streams as files. A stream is read from a file, or from standard
//! input where the file is `-`, and written to standard output, or to a file with `--out`.
//!
//! `annotate` names each code of a stream, one per line, as keripy's `kli` annotates one;
//! `deannotate` makes the stream again from that text. `verify` takes every key event, registry
//! event and credential a stream holds into the controller's state for the length of the
//! command, writes nothing, and says what verifies: each event's outcome, and each credential's
//! report and state. It needs no passcode.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::credential::{credentials_in, held_state, read_export, verified_held};
use crate::keeper::open_to_read;
use crate::log::{bytes_of, given};
use crate::out::{plain, print};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Stream {
    /// Write a stream with each of its codes named, one per line, as text a person can read.
    Annotate(Annotate),
    /// Make a stream again from the text `annotate` writes: the names and comments are left out.
    Deannotate(Annotate),
    /// Verify every key event, registry event and credential in a stream, against what the
    /// controller holds. Nothing is written; the command fails where anything is refused or a
    /// credential does not verify.
    Verify(Verify),
}

#[derive(Args)]
pub struct Annotate {
    /// The file to read, or "-" for standard input.
    file: PathBuf,
    /// The file to write. Without it, standard output.
    #[arg(long, short)]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct Verify {
    /// The stream: a file, or "-" for standard input. A copy of a set as `credential export`
    /// writes it, with its proof, is read too.
    file: PathBuf,
    /// Report only these credentials, by digest; each must be in the stream.
    #[arg(long, value_name = "SAID")]
    check: Vec<String>,
}

pub fn run(command: Stream, global: &Global) -> Result<()> {
    match command {
        Stream::Annotate(c) => annotate(c, global),
        Stream::Deannotate(c) => deannotate(c, global),
        Stream::Verify(c) => verify(c, global),
    }
}

/// The bytes of a file, or of standard input for `-`.
fn read(file: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let read = match file.as_os_str() == "-" {
        true => std::io::stdin().read_to_end(&mut bytes),
        false => std::fs::File::open(file).and_then(|mut f| f.read_to_end(&mut bytes)),
    };
    read.or_else(|e| fail(format!("could not read {}: {e}", file.display())))?;
    Ok(bytes)
}

/// Writes bytes to a file, or to standard output; with `--json`, gives them in the answer.
fn write(out: Option<&Path>, bytes: &[u8], global: &Global, field: &str) -> Result<()> {
    match (out, global.json) {
        (Some(path), _) => std::fs::write(path, bytes)
            .or_else(|e| fail(format!("could not write {}: {e}", path.display())))?,
        (None, false) => std::io::stdout()
            .write_all(bytes)
            .or_else(|e| fail(format!("could not write: {e}")))?,
        (None, true) => {}
    }
    if global.json {
        let mut answer = Map::new();
        answer.insert(field.into(), given(bytes));
        print(true, answer, |_| String::new());
    }
    Ok(())
}

fn annotate(c: Annotate, global: &Global) -> Result<()> {
    let stream = read(&c.file)?;
    let text = crate::party::call("stream.annotate", json!({ "stream": given(&stream) }))?;
    write(
        c.out.as_deref(),
        plain(&text["text"]).as_bytes(),
        global,
        "text",
    )
}

fn deannotate(c: Annotate, global: &Global) -> Result<()> {
    let text = read(&c.file)?;
    let Ok(text) = String::from_utf8(text) else {
        return fail(format!("{} is not text", c.file.display()));
    };
    let stream = crate::party::call("stream.deannotate", json!({ "text": text }))?;
    write(
        c.out.as_deref(),
        &bytes_of(&stream["stream"])?,
        global,
        "stream",
    )
}

fn verify(c: Verify, global: &Global) -> Result<()> {
    let (stream, set) = read_export(&c.file)?;
    let session = open_to_read(global)?;
    // Taken into this command's state only: the session is never committed.
    let taken = session.call("party.take", json!({ "stream": given(&stream) }))?;
    let found = credentials_in(&stream)?;
    for said in &c.check {
        if !found.iter().any(|f| f.credential.said() == said) {
            return fail(format!("the stream holds no credential {said}"));
        }
    }
    let mut credentials = Vec::new();
    for signed in &found {
        let said = signed.credential.said();
        if !c.check.is_empty() && !c.check.iter().any(|s| s == said) {
            continue;
        }
        // The proof of a copy of a set comes with the export, not in the stream.
        let mut kept = json!({ "registry": signed.credential.registry() });
        if let (Some(set), 1) = (&set, found.len()) {
            kept["set"] = set.clone();
        }
        let mut verified = verified_held(&session, said, &kept)?;
        verified.insert("state".into(), held_state(&session, said, &kept));
        credentials.push(Value::Object(verified));
    }
    let refused = taken["refused"].as_array().cloned().unwrap_or_default();
    let ok = refused.is_empty() && credentials.iter().all(|r| r["ok"] == true);
    let mut answer = Map::new();
    answer.insert("ok".into(), json!(ok));
    answer.insert("taken".into(), taken["taken"].clone());
    answer.insert("released".into(), taken["released"].clone());
    answer.insert("refused".into(), json!(refused));
    answer.insert("credentials".into(), json!(credentials));
    let verdict = answer.clone();
    print(global.json, answer, verified_lines);
    match verdict["ok"] == true {
        true => Ok(()),
        false => fail(format!("the stream {} does not verify", c.file.display())),
    }
}

fn verified_lines(a: &Map<String, Value>) -> String {
    let mut out = crate::log::taken_lines(a);
    for c in a["credentials"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "credential {}  {}\n",
            plain(&c["said"]),
            match c["ok"] == true {
                true => format!("verifies, {}", plain(&c["state"])),
                false => format!(
                    "does not verify: {}",
                    c["report"]["problems"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(plain)
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            }
        ));
    }
    out.push_str(match a["ok"] == true {
        true => "the stream verifies\n",
        false => "the stream does not verify\n",
    });
    out
}
