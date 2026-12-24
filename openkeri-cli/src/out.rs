//! What a command prints: text for a person, or with `--json` one JSON object for a script.
//! The object holds the fields of the interface's own answers that the command reports, and
//! `"ok": true`; a refusal is `{"ok": false, "error": ...}`.

use std::io::{ErrorKind, Write};

use openkeri::error::Result;
use openkeri::wipe;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

/// Writes to standard output. A reader that closed it, as `head` does, has what it wants: the
/// rest is dropped, and the command ends as it would have.
pub fn bytes(bytes: &[u8]) -> Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => {
            crate::fail(format!("could not write to standard output: {e}"))
        }
        _ => Ok(()),
    }
}

/// A line on standard output. The command's work is done by the time it reports, so where the
/// line cannot be written the command says so and ends with a failure.
pub fn line(text: &str) {
    if let Err(e) = bytes(Zeroizing::new([text, "\n"].concat()).as_bytes()) {
        eprintln!("openkeri: {}", e.0);
        std::process::exit(1);
    }
}

/// Prints an answer. What is printed may be a secret (`salt new`), so the copies made to print
/// it are wiped.
pub fn print(
    json: bool,
    mut answer: Map<String, Value>,
    text: impl FnOnce(&Map<String, Value>) -> String,
) {
    if json {
        let mut object = Map::new();
        object.insert("ok".into(), Value::Bool(true));
        object.append(&mut answer);
        line(&wipe::json(&wipe::Json(Value::Object(object))));
    } else {
        let text = Zeroizing::new(text(&answer));
        wipe::map(&mut answer);
        if !text.is_empty() {
            line(text.trim_end());
        }
    }
}

/// Labelled lines, the labels in one column.
pub fn lines(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(label, _)| label.len()).max().unwrap_or(0);
    rows.iter()
        .map(|(label, value)| format!("{label:width$}  {value}\n"))
        .collect()
}

/// A value as a person reads it: text as it is, a list joined by spaces, nothing as "none".
pub fn plain(value: &Value) -> String {
    match value {
        Value::Null => "none".into(),
        Value::String(s) => s.clone(),
        Value::Array(items) if items.is_empty() => "none".into(),
        Value::Array(items) => items.iter().map(plain).collect::<Vec<_>>().join(" "),
        other => other.to_string(),
    }
}
