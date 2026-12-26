//! The WebAssembly interface: [`crate::call`], exported.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// One operation over JSON. See the crate for the operations. The copies of the arguments and
/// of the answer in WebAssembly's memory are wiped before it returns: the arguments' is taken
/// by value for that, and the answer's becomes a JavaScript string here. The JavaScript strings
/// are the host's, and nothing can wipe one.
#[wasm_bindgen(unchecked_return_type = "string")]
pub fn call(operation: &str, arguments: String) -> JsValue {
    JsValue::from_str(&answer(operation, arguments))
}

fn answer(operation: &str, arguments: String) -> Zeroizing<String> {
    let arguments = Zeroizing::new(arguments);
    Zeroizing::new(crate::call(operation, &arguments))
}

/// The exported function answers as [`crate::call`] does. CI runs this natively, with the
/// feature on.
#[cfg(test)]
mod tests {
    #[test]
    fn the_export_answers_as_the_function_does() {
        for (operation, arguments) in [
            ("webs.schema", "{}"),
            (
                "salt.nonce",
                r#"{"salt":"0AAwMTIzNDU2Nzg5YWJjZGVm","path":"a","tier":"test"}"#,
            ),
            ("no-such-operation", "{}"),
        ] {
            let answer = super::answer(operation, arguments.into());
            assert_eq!(*answer, crate::call(operation, arguments));
        }
        let answer = super::answer("webs.schema", "{}".into());
        let value: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(value["ok"], true, "{}", *answer);
    }
}
