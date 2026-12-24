//! The WebAssembly interface: `api::call`, exported.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// One operation over JSON. See `api` for the operations. The copies of the arguments and of the
/// answer in WebAssembly's memory are wiped before it returns: the arguments' is taken by value
/// for that, and the answer's becomes a JavaScript string here. The JavaScript strings are the
/// host's, and nothing can wipe one.
#[wasm_bindgen(unchecked_return_type = "string")]
pub fn call(operation: &str, arguments: String) -> JsValue {
    JsValue::from_str(&answer(operation, arguments))
}

fn answer(operation: &str, arguments: String) -> Zeroizing<String> {
    let arguments = Zeroizing::new(arguments);
    Zeroizing::new(crate::api::call(operation, &arguments))
}

/// The exported function answers as `api::call` does. CI runs this natively, with the feature on.
#[cfg(test)]
mod tests {
    #[test]
    fn the_export_answers_as_the_api_does() {
        let seed = crate::cesr::encode(crate::cesr::SEED, &[5; 32]).unwrap();
        let seed = serde_json::json!({ "seed": seed }).to_string();
        let answer = super::answer("key", seed.clone());
        assert_eq!(*answer, crate::api::call("key", &seed));
        let value: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(value["ok"], true, "{}", *answer);
        assert!(
            value["key"].as_str().is_some_and(|k| k.starts_with('D')),
            "{}",
            *answer
        );
        let refused: serde_json::Value =
            serde_json::from_str(&super::answer("no-such-operation", "{}".into())).unwrap();
        assert_eq!(refused["ok"], false);
    }
}
