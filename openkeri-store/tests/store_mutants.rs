//! Tests that kill the mutants of `src/lib.rs` that no other test caught (test plan 3.2). Each
//! test holds the code to one behaviour that a mutant of it changes. Every mutant of the file
//! is caught, so the list of equivalents at the end is empty.

use openkeri::store::{Change, Store};
use openkeri_store::File;

/// A path for one test's file, removed when the test ends.
struct Temp(std::path::PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "openkeri-store-mutants-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(openkeri_store::seal_path(&self.0));
    }
}

fn records(pairs: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    pairs
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

#[test]
fn a_page_of_the_file_starts_at_its_key_and_stops_at_its_limit() {
    let temp = Temp::new("page");
    let mut file = File::open(&temp.0).unwrap();
    file.apply(&[
        Change::put("t", b"c".to_vec(), b"three".to_vec()),
        Change::put("t", b"a".to_vec(), b"one".to_vec()),
        Change::put("t", b"d".to_vec(), b"four".to_vec()),
        Change::put("t", b"b".to_vec(), b"two".to_vec()),
        Change::put("u", b"b".to_vec(), b"other".to_vec()),
    ])
    .unwrap();
    assert_eq!(
        file.page("t", b"b", 2).unwrap(),
        records(&[("b", "two"), ("c", "three")])
    );
    // A key that is not held starts the page at the next key that is.
    assert_eq!(
        file.page("t", b"bb", 5).unwrap(),
        records(&[("c", "three"), ("d", "four")])
    );
    assert_eq!(
        file.page("t", b"", 9).unwrap(),
        records(&[("a", "one"), ("b", "two"), ("c", "three"), ("d", "four")])
    );
    assert_eq!(file.page("u", b"", 9).unwrap(), records(&[("b", "other")]));
    assert!(file.page("t", b"e", 5).unwrap().is_empty());
    assert!(file.page("none", b"", 5).unwrap().is_empty());
}

#[test]
fn a_file_shows_its_name_and_nothing_of_its_records() {
    let temp = Temp::new("debug");
    let file = File::open(&temp.0).unwrap();
    assert_eq!(format!("{file:?}"), "File");
}

// Mutants of openkeri-store/src/lib.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 0790646).
//
// None: the 11 that survived before are caught by the tests above.
