//! JSON that holds a secret, wiped when it is dropped. The JSON interface ([`crate::api`]) takes
//! seeds, salts and passcodes as text in a JSON map, and gives some back, and `serde_json` wipes
//! nothing. A Rust host of that interface can hold what it sends and what it gets in these.
//!
//! Every other secret of this crate is in a type of its own that is wiped when dropped:
//! [`Signer`](crate::keys::Signer), [`Made`](crate::keep::Made),
//! [`Sequence`](crate::keep::Sequence), `Derived`, [`Keeper`](crate::keep::Keeper), or a
//! `Zeroizing` of the `zeroize` crate.
//!
//! What a wipe does not reach: a copy the compiler made on the stack or in a register as a value
//! moved, a page the operating system wrote to disk, and a copy the caller made.

use std::fmt;
use std::io::{self, Write};
use std::ops::{Deref, DerefMut};

use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A JSON value whose texts are wiped when it is dropped. `Debug` shows none of it.
#[derive(Default)]
pub struct Json(pub Value);

impl Deref for Json {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for Json {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl fmt::Debug for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Json(..)")
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        value(&mut self.0);
    }
}

impl ZeroizeOnDrop for Json {}

/// Wipes every text in a value, at any depth. The labels of a map stay.
pub fn value(held: &mut Value) {
    match held {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(value),
        Value::Object(inner) => map(inner),
        _ => {}
    }
}

/// Wipes every text in a map, at any depth. The labels stay.
pub fn map(held: &mut Map<String, Value>) {
    held.values_mut().for_each(value);
}

/// The text of a secret that is ASCII, as every primitive and every base32 text is, wiped when
/// dropped; `None` where a byte is not ASCII. `std::str::from_utf8` looks each byte up in a table,
/// so it reads memory at places the secret picks. This reads every byte the same way.
pub fn ascii(secret: &[u8]) -> Option<Zeroizing<String>> {
    if secret.iter().fold(0, |all, byte| all | byte) >= 0x80 {
        return None;
    }
    let mut text = Zeroizing::new(String::with_capacity(secret.len()));
    text.extend(secret.iter().map(|&byte| char::from(byte & 0x7f)));
    Some(text)
}

/// A map of one label, with the value moved in. `json!` would copy it, and leave what it copied
/// from as it was.
pub fn labelled(label: &str, held: Value) -> Value {
    Value::Object(Map::from_iter([(label.to_string(), held)]))
}

/// A value as JSON text, wiped when dropped. `Value::to_string` gives the same text, and leaves
/// parts of it in the memory its buffer had before it grew.
pub fn json(held: &Value) -> Zeroizing<String> {
    let mut out = Growing(Zeroizing::new(Vec::with_capacity(256)));
    serde_json::to_writer(&mut out, held).expect("a value is written to memory");
    let bytes = std::mem::take(&mut *out.0);
    Zeroizing::new(String::from_utf8(bytes).expect("JSON is UTF-8"))
}

/// A buffer that wipes the memory it leaves when it grows.
struct Growing(Zeroizing<Vec<u8>>);

impl Write for Growing {
    fn write(&mut self, more: &[u8]) -> io::Result<usize> {
        let needed = self.0.len() + more.len();
        if needed > self.0.capacity() {
            let mut larger = Vec::with_capacity(needed.max(self.0.capacity() * 2));
            larger.extend_from_slice(&self.0);
            // The buffer it replaces is wiped as it is dropped.
            self.0 = Zeroizing::new(larger);
        }
        self.0.extend_from_slice(more);
        Ok(more.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn held() -> Value {
        json!({ "seed": "Asecret", "n": 7, "deep": [{ "salt": "0Asalt" }, null, true] })
    }

    #[test]
    fn ascii_is_text_and_nothing_else_is() {
        let all: Vec<u8> = (0..0x80).collect();
        assert_eq!(ascii(&all).unwrap().as_bytes(), all);
        assert_eq!(ascii(b"").unwrap().as_str(), "");
        for at in 0..all.len() {
            let mut wrong = all.clone();
            wrong[at] |= 0x80;
            assert!(ascii(&wrong).is_none(), "{at}");
        }
        assert!(ascii("0Asalté".as_bytes()).is_none());
    }

    #[test]
    fn the_text_is_the_one_serde_json_writes() {
        let long = json!({ "list": vec!["0Asalt \"quoted\" é"; 200] });
        for one in [held(), long, Value::Null] {
            assert_eq!(*json(&one), one.to_string());
        }
    }

    #[test]
    fn every_text_is_wiped_and_the_rest_stays() {
        let mut one = held();
        value(&mut one);
        assert_eq!(
            one,
            json!({ "seed": "", "n": 7, "deep": [{ "salt": "" }, null, true] })
        );
    }

    #[test]
    fn a_labelled_value_is_the_map_of_it() {
        assert_eq!(labelled("a", held()), json!({ "a": held() }));
    }

    #[test]
    fn debug_shows_nothing_of_it() {
        assert_eq!(format!("{:?}", Json(held())), "Json(..)");
    }
}
