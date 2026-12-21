//! SAD paths: where in a field map a signature or other attachment points.
//! A path is `-` for the whole map, then components separated by `-`. A
//! component is a field's label, or a number: the place of a field in a map
//! or of an element in a list. A path is written in a stream as Base64 text
//! (the `4A`, `5A` and `6A` codes).

use serde_json::Value;

use crate::cesr::Primitive;
use crate::error::{err, Result};

fn components(path: &str) -> Result<Vec<&str>> {
    let Some(rest) = path.strip_prefix('-') else {
        return err(format!("the path '{path}' does not start with '-'"));
    };
    Ok(rest
        .strip_suffix('-')
        .unwrap_or(rest)
        .split('-')
        .filter(|_| !rest.is_empty())
        .collect())
}

/// The part of `sad` that `path` points to.
pub fn resolve<'a>(sad: &'a Value, path: &str) -> Result<&'a Value> {
    let mut at = sad;
    for component in components(path)? {
        let place = crate::decimal::<usize>(component);
        let next = match (at, place) {
            (Value::Object(map), Some(n)) => map.values().nth(n),
            (Value::Object(map), None) => map.get(component),
            (Value::Array(list), Some(n)) => list.get(n),
            (Value::Array(_), None) => {
                return err(format!(
                    "'{component}' in the path '{path}' points into a list and is not a number"
                ))
            }
            _ => {
                return err(format!(
                    "'{component}' in the path '{path}' points into a value that is not a map or a list"
                ))
            }
        };
        at = next.ok_or_else(|| {
            crate::Error(format!(
                "'{component}' in the path '{path}' points to nothing"
            ))
        })?;
    }
    Ok(at)
}

/// A path as a primitive in the text domain.
pub fn encode(path: &str) -> Result<String> {
    components(path)?;
    Primitive::base64_text(path)?.text()
}

/// The path a primitive holds.
pub fn decode(text: &str) -> Result<String> {
    let (primitive, used) = Primitive::parse_text(text)?;
    let path = primitive.as_base64_text()?;
    if used != text.len() {
        return err("the text goes on after the path");
    }
    components(&path)?;
    Ok(path)
}
