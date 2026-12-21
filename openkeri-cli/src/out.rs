//! What a command prints: text for a person, or with `--json` one JSON object for a script.
//! The object holds the fields of the interface's own answers that the command reports, and
//! `"ok": true`; a refusal is `{"ok": false, "error": ...}`.

use serde_json::{Map, Value};

pub fn print(
    json: bool,
    mut answer: Map<String, Value>,
    text: impl FnOnce(&Map<String, Value>) -> String,
) {
    if json {
        let mut object = Map::new();
        object.insert("ok".into(), Value::Bool(true));
        object.append(&mut answer);
        println!("{}", Value::Object(object));
    } else {
        let text = text(&answer);
        if !text.is_empty() {
            println!("{}", text.trim_end());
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
