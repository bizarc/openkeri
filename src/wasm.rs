//! The WebAssembly interface: `api::call`, exported.

use wasm_bindgen::prelude::*;

/// One operation over JSON. See `api` for the operations.
#[wasm_bindgen]
pub fn call(operation: &str, arguments: &str) -> String {
    crate::api::call(operation, arguments)
}
