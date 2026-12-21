//! The WebAssembly interface: `api::call`, exported.

use wasm_bindgen::prelude::*;

/// One operation over JSON. See `api` for the operations.
#[wasm_bindgen]
pub fn call(operation: &str, arguments: &str) -> String {
    crate::api::call(operation, arguments)
}

/// The exported function answers as `api::call` does. CI runs this natively, with the feature on.
#[cfg(test)]
mod tests {
    #[test]
    fn the_export_answers_as_the_api_does() {
        let seed = crate::cesr::encode(crate::cesr::SEED, &[5; 32]).unwrap();
        let seed = serde_json::json!({ "seed": seed }).to_string();
        let answer = super::call("key", &seed);
        assert_eq!(answer, crate::api::call("key", &seed));
        let value: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(value["ok"], true, "{answer}");
        assert!(
            value["key"].as_str().is_some_and(|k| k.starts_with('D')),
            "{answer}"
        );
        let refused: serde_json::Value =
            serde_json::from_str(&super::call("no-such-operation", "{}")).unwrap();
        assert_eq!(refused["ok"], false);
    }
}
