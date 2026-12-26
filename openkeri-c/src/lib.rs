//! openkeri for C, and for each language that calls C: [`openkeri_json::call`] as one function.
//!
//! `include/openkeri.h` is the interface, and says what a caller may rely on. The operations are
//! those of [`openkeri::api`] and of [`openkeri_json`], which adds the ones made from the
//! sibling crates.
//!
//! The crate exists because `openkeri` and `openkeri-json` forbid unsafe code, and C cannot be reached without it.
//! The unsafe code of the interface is all here: a string read from the caller's pointer, and an
//! answer given out as a pointer and taken back.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

use zeroize::{Zeroize, Zeroizing};

/// An answer as the C caller holds it: its bytes and a NUL, in an allocation of just that size.
/// The size is found again from the NUL, so an answer holds no other: JSON writes one as `\u0000`.
fn give(answer: &str) -> *const c_char {
    debug_assert!(!answer.as_bytes().contains(&0));
    // Made at its full size, so that no smaller copy of a secret is left behind by growing it.
    let mut bytes = Vec::with_capacity(answer.len() + 1);
    bytes.extend_from_slice(answer.as_bytes());
    bytes.push(0);
    Box::into_raw(bytes.into_boxed_slice()) as *const c_char
}

/// The caller's text, or what is wrong with it.
///
/// # Safety
///
/// `text` is null, or points to bytes that end with a NUL and do not change while they are read.
unsafe fn text<'a>(text: *const c_char, what: &str) -> Result<&'a str, String> {
    if text.is_null() {
        return Err(format!("{what}: a null pointer"));
    }
    // SAFETY: not null, and the caller promises the rest.
    unsafe { CStr::from_ptr(text) }
        .to_str()
        .map_err(|_| format!("{what}: not UTF-8"))
}

/// A refusal in the form `call` gives one. `why` holds no character that JSON escapes.
fn refused(why: &str) -> String {
    format!(r#"{{"ok":false,"error":"{why}"}}"#)
}

/// One operation over JSON. See `include/openkeri.h`.
///
/// # Safety
///
/// Each argument is null, or points to bytes that end with a NUL and do not change during the
/// call.
#[no_mangle]
pub unsafe extern "C" fn openkeri_call(
    operation: *const c_char,
    arguments: *const c_char,
) -> *const c_char {
    // SAFETY: what this function asks of its caller.
    let read = unsafe {
        (
            text(operation, "the operation"),
            text(arguments, "the arguments"),
        )
    };
    let answer = Zeroizing::new(match read {
        // A panic may not cross into C. The crate means to have none: a caller that meets one
        // gets an answer, and has found a defect.
        (Ok(operation), Ok(arguments)) => catch_unwind(AssertUnwindSafe(|| {
            openkeri_json::call(operation, arguments)
        }))
        .unwrap_or_else(|_| refused("openkeri stopped inside this call, which is a defect in it")),
        (Err(why), _) | (_, Err(why)) => refused(&why),
    });
    give(&answer)
}

/// Wipes and frees an answer. See `include/openkeri.h`.
///
/// # Safety
///
/// `answer` is null, or an answer of `openkeri_call` that is unchanged and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn openkeri_free(answer: *const c_char) {
    if answer.is_null() {
        return;
    }
    // SAFETY: `give` made it: a boxed slice that ends at its first NUL.
    let mut bytes = unsafe {
        let size = CStr::from_ptr(answer).to_bytes_with_nul().len();
        Box::from_raw(std::ptr::slice_from_raw_parts_mut(answer as *mut u8, size))
    };
    bytes.zeroize();
}

/// The version of this library. See `include/openkeri.h`.
#[no_mangle]
pub extern "C" fn openkeri_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}
