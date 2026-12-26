//! The C interface, called as C calls it: what crosses it, what is wiped, and what threads may do.
//! `interface.c` and `check.sh` build a C program against the libraries.

#[path = "../../tests/support/freed.rs"]
mod freed;

use std::ffi::{CStr, CString};

use freed::{freed_by, holds, Freed};
use openkeri_c::{openkeri_call, openkeri_free, openkeri_version};
use serde_json::{json, Value};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

fn call(operation: &str, arguments: Value) -> Value {
    let operation = CString::new(operation).unwrap();
    let arguments = CString::new(arguments.to_string()).unwrap();
    // SAFETY: both are text that ends with a NUL, and the answer is freed once, unchanged.
    unsafe {
        let answer = openkeri_call(operation.as_ptr(), arguments.as_ptr());
        let read = serde_json::from_slice(CStr::from_ptr(answer).to_bytes()).unwrap();
        openkeri_free(answer);
        read
    }
}

#[test]
fn an_answer_is_what_the_api_answers() {
    let arguments = json!({ "salt": "0AAwMTIzNDU2Nzg5YWJjZGVm", "tier": "test" });
    let ours = call("keep.key", arguments.clone());
    assert_eq!(ours["ok"], true, "{ours}");
    let api = openkeri::api::call("keep.key", &arguments.to_string());
    assert_eq!(ours, serde_json::from_str::<Value>(&api).unwrap());
    // An operation made from a sibling crate.
    let ours = call("webs.schema", json!({}));
    assert_eq!(ours["ok"], true, "{ours}");
    let json = openkeri_json::call("webs.schema", "{}");
    assert_eq!(ours, serde_json::from_str::<Value>(&json).unwrap());
    let arguments = json!({ "prefix": "EKYLUMmNPZeEs77Zvclf0bSN5IN-mLfLpx2ySb-HDlk4" });
    let ours = call("tsp.vid", arguments.clone());
    assert_eq!(ours["ok"], true, "{ours}");
    let json = openkeri_json::call("tsp.vid", &arguments.to_string());
    assert_eq!(ours, serde_json::from_str::<Value>(&json).unwrap());
}

/// JSON writes a NUL as an escape, so an answer that holds one ends where it should.
#[test]
fn a_nul_in_a_value_does_not_end_the_answer() {
    let data = json!({ "d": "", "text": "before\u{0}after" });
    let answer = call("said", json!({ "data": data }));
    assert_eq!(answer["ok"], true, "{answer}");
    assert!(
        answer.to_string().contains("before\\u0000after"),
        "{answer}"
    );
}

#[test]
fn null_and_text_that_is_not_utf_8_are_refused() {
    let refused = |operation: *const _, arguments: *const _| {
        // SAFETY: each is null or a literal that ends with a NUL.
        unsafe {
            let answer = openkeri_call(operation, arguments);
            let read: Value = serde_json::from_slice(CStr::from_ptr(answer).to_bytes()).unwrap();
            openkeri_free(answer);
            assert_eq!(read["ok"], false);
            read["error"].as_str().unwrap().to_string()
        }
    };
    let (name, none, bad) = (c"salt.new".as_ptr(), std::ptr::null(), c"\xff".as_ptr());
    assert_eq!(
        refused(none, c"{}".as_ptr()),
        "the operation: a null pointer"
    );
    assert_eq!(refused(name, none), "the arguments: a null pointer");
    assert_eq!(refused(bad, c"{}".as_ptr()), "the operation: not UTF-8");
    assert_eq!(refused(name, bad), "the arguments: not UTF-8");
    // SAFETY: null is allowed.
    unsafe { openkeri_free(none) };
}

/// The seed an answer gave is in none of the memory that the call and the free gave back.
#[test]
fn an_answer_is_wiped_when_it_is_freed() {
    let operation = CString::new("keep.key").unwrap();
    let arguments =
        CString::new(json!({ "salt": "0AAwMTIzNDU2Nzg5YWJjZGVm", "tier": "test" }).to_string())
            .unwrap();
    // The seed is looked for in a form that no code under test made.
    let answer = call(
        "keep.key",
        serde_json::from_slice(arguments.as_bytes()).unwrap(),
    );
    let seed = answer["seed"].as_str().unwrap().to_string();
    let ((), held) = freed_by(|| {
        // SAFETY: as in `call`.
        unsafe { openkeri_free(openkeri_call(operation.as_ptr(), arguments.as_ptr())) }
    });
    assert!(!holds(&held, seed.as_bytes()));
    // The search finds one that is not wiped.
    let ((), held) = freed_by(|| drop(seed.clone()));
    assert!(holds(&held, seed.as_bytes()));
}

/// A party belongs to its thread, and its number names no party on another, even one that has a
/// party of its own.
#[test]
fn a_party_is_not_reached_from_another_thread() {
    let ours = call("party.open", json!({}))["party"].clone();
    let there = ours.clone();
    std::thread::spawn(move || {
        let theirs = call("party.open", json!({}))["party"].clone();
        assert_ne!(there, theirs);
        let answer = call("party.export", json!({ "party": there }));
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(
            call("party.close", json!({ "party": there }))["closed"],
            false
        );
        assert_eq!(call("party.export", json!({ "party": theirs }))["ok"], true);
    })
    .join()
    .unwrap();
    assert_eq!(call("party.export", json!({ "party": ours }))["ok"], true);
}

#[test]
fn threads_call_at_the_same_time_and_an_answer_may_be_freed_on_another() {
    let of = |n: usize| json!({ "salt": "0AAwMTIzNDU2Nzg5YWJjZGVm", "tier": "test", "kidx": n });
    let alone: Vec<Value> = (0..8).map(|n| call("keep.key", of(n))).collect();
    std::thread::scope(|s| {
        for (n, alone) in alone.iter().enumerate() {
            s.spawn(move || (0..20).for_each(|_| assert_eq!(call("keep.key", of(n)), *alone)));
        }
    });
    // SAFETY: literals that end with a NUL, and one free of an unchanged answer.
    let answer = unsafe { openkeri_call(c"salt.new".as_ptr(), c"{}".as_ptr()) } as usize;
    std::thread::spawn(move || unsafe { openkeri_free(answer as *const _) })
        .join()
        .unwrap();
}

#[test]
fn the_version_is_the_crates() {
    // SAFETY: a literal that ends with a NUL.
    let version = unsafe { CStr::from_ptr(openkeri_version()) };
    assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
}

/// The header declares each function that the library exports, and no other.
#[test]
fn the_header_declares_what_the_library_exports() {
    let names = |text: &str, before: &str| -> Vec<String> {
        let mut found: Vec<String> = text
            .lines()
            .filter(|l| l.starts_with(before))
            .filter_map(|l| {
                let from = l.find("openkeri_")?;
                l[from..].split('(').next().map(str::to_string)
            })
            .collect();
        found.sort();
        found
    };
    let source = include_str!("../src/lib.rs");
    let mut exported = names(source, "pub unsafe extern \"C\" fn");
    exported.extend(names(source, "pub extern \"C\" fn"));
    exported.sort();
    let header = include_str!("../include/openkeri.h");
    let mut declared = names(header, "const char *openkeri_");
    declared.extend(names(header, "void openkeri_"));
    declared.sort();
    assert_eq!(declared, exported);
    assert_eq!(declared.len(), 3);
}
