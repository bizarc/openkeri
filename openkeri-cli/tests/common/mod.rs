//! What the tests share: a directory of their own, and the binary run as a process.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

pub const PASSCODE: &str = "an-example-passcode-of-30-chars";

/// A directory of its own for each test.
pub fn dir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The binary, on a store, with the passcode in the variable and nothing on standard input.
pub fn openkeri(store: &Path, args: &[&str]) -> Output {
    run(store, Some(PASSCODE), args, None)
}

pub fn run(store: &Path, passcode: Option<&str>, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openkeri"));
    command
        .args(args)
        .env("OPENKERI_STORE", store)
        .env_remove("OPENKERI_PASSCODE")
        .env_remove("OPENKERI_PASSCODE_FILE")
        .env_remove("OPENKERI_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(code) = passcode {
        command.env("OPENKERI_PASSCODE", code);
    }
    let mut child = command.spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        if let Some(input) = input {
            stdin.write_all(input).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

pub fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "the command failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

pub fn refused(output: &Output) -> String {
    assert!(
        !output.status.success(),
        "the command succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8(output.stderr.clone()).unwrap()
}

pub fn json(output: &Output) -> Value {
    let text = ok(output);
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
    assert_eq!(value["ok"], true, "{value}");
    value
}

/// A store with a sealed keeper at the test tier.
pub fn keeper(dir: &Path) -> PathBuf {
    let store = dir.join("controller.redb");
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    store
}
pub mod services;
