//! The secrets a command reads or makes are gone from memory once it ends. Each test runs a
//! command in this process and looks for them in the memory it gave back.
//!
//! The arguments are parsed before the memory is watched: `clap` and the operating system keep
//! copies of `--salt` that nothing here can wipe.

#[path = "../../tests/support/freed.rs"]
mod freed;

use std::path::{Path, PathBuf};

use clap::Parser;
use freed::{freed_by, holds, Freed};
use openkeri::cesr;
use openkeri::salt::Tier;

use crate::{Cli, Global};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

const PASSCODE: &str = "k7Qx2mVb9Tz4LwP1sRd8Y-and-more";
const NEXT: &str = "Zp4cN8uJ3hGf6XyBq0AeW-another";

fn bytes(name: &str) -> Vec<u8> {
    cesr::decode(&cesr::digest(name.as_bytes())).unwrap().1
}

struct Place {
    dir: PathBuf,
}

impl Place {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("openkeri-wiped-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("passcode"), format!("{PASSCODE}\n")).unwrap();
        Self { dir }
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    }

    fn global(&self) -> Global {
        Global {
            store: self.dir.join("store"),
            json: false,
            passcode_file: Some(self.dir.join("passcode")),
        }
    }

    /// Runs a command, and gives the memory it freed.
    fn run(&self, args: &[&str]) -> Vec<u8> {
        let command = Cli::parse_from([&["openkeri"], args].concat()).command;
        let global = self.global();
        let (done, held) = freed_by(|| crate::run(command, &global));
        done.unwrap_or_else(|e| panic!("{}: {}", args[0], e.0));
        held
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all::<&Path>(&self.dir);
    }
}

/// Fails where the memory holds one of the secrets, naming it and not showing it.
#[track_caller]
fn none_of(secrets: &[(&str, &[u8])], held: &[u8]) {
    let left: Vec<&str> = secrets
        .iter()
        .filter(|(_, secret)| holds(held, secret))
        .map(|(name, _)| *name)
        .collect();
    assert!(left.is_empty(), "left in freed memory: {}", left.join(", "));
}

#[test]
fn a_keeper_under_a_passcode() {
    let place = Place::new("keeper");
    let raw = bytes("a salt")[..16].to_vec();
    let salt = cesr::encode("0A", &raw).unwrap();
    let seed = openkeri::keep::passcode(PASSCODE, Tier::Test).unwrap().0;
    let seed_raw = cesr::decode(&seed).unwrap().1;
    let secrets: [(&str, &[u8]); 6] = [
        ("passcode", PASSCODE.as_bytes()),
        ("next passcode", NEXT.as_bytes()),
        ("salt", salt.as_bytes()),
        ("salt's bytes", &raw),
        ("passcode's seed", seed.as_bytes()),
        ("passcode's seed's bytes", &seed_raw),
    ];
    for args in [
        &["keeper", "new", "--tier", "test", "--salt", &salt][..],
        &["id", "new", "one"],
        &["id", "rotate", "one"],
        &[
            "keeper",
            "passcode",
            "--new-passcode-file",
            &place.file("next", NEXT),
        ],
    ] {
        none_of(&secrets, &place.run(args));
    }
}

#[test]
fn the_secret_of_a_witness_code() {
    let place = Place::new("codes");
    place.run(&["keeper", "new", "--tier", "test"]);
    let secret = openkeri::codes::base32_encode(&bytes("a code secret")[..20]);
    let global = place.global();
    let ((), held) = freed_by(|| {
        let mut session = crate::keeper::open_with_keys(&global).unwrap();
        crate::codes::keep(&mut session, "own", "witness", &secret).unwrap();
        session.commit().unwrap();
        let session = crate::keeper::open_with_keys(&global).unwrap();
        let kept = crate::codes::kept(&session, "own", "witness").unwrap();
        assert!(
            kept.as_deref() == Some(&secret),
            "the secret came back changed"
        );
    });
    none_of(&[("code secret", secret.as_bytes())], &held);
}

#[test]
fn a_passkeys_secret_and_a_recovery_code() {
    let place = Place::new("derive");
    let raw = bytes("a passkey's secret");
    let text = cesr::b64_encode(&raw);
    let file = place.file("secret", &format!("{text}\n"));
    for args in [
        ["key", "derive", "--secret-file", &file],
        ["recovery", "key", "--code-file", &file],
    ] {
        none_of(
            &[("secret", text.as_bytes()), ("secret's bytes", &raw)],
            &place.run(&args),
        );
    }
}

/// The salt of a registry a store keeps, and its record as it is written there.
fn salt_and_record(place: &Place, name: &str) -> (String, serde_json::Value) {
    let session = crate::keeper::open_with_keys(&place.global()).unwrap();
    let raw = session.get(crate::party::REGISTRY, name).unwrap().unwrap();
    let record = serde_json::from_slice(&raw).unwrap();
    let salt = crate::credential::salt_of(&session, &record).unwrap();
    (salt.to_string(), record)
}

/// Whether the store's file has a salt in it anywhere, as text or as bytes.
fn in_the_file(place: &Place, salt: &str) -> bool {
    let file = std::fs::read(place.dir.join("store")).unwrap();
    holds(&file, salt.as_bytes()) || holds(&file, &cesr::decode(salt).unwrap().1)
}

#[test]
fn the_salt_of_a_blindable_registry_is_sealed_in_the_store() {
    let place = Place::new("registry");
    place.run(&["keeper", "new", "--tier", "test"]);
    place.run(&["id", "new", "own"]);
    let made = place.run(&["registry", "new", "own", "hidden", "--blindable"]);
    let (salt, record) = salt_and_record(&place, "hidden");
    let refreshed = place.run(&["registry", "refresh", "hidden"]);
    let raw = cesr::decode_as("0A", &salt).unwrap();
    for held in [&made, &refreshed] {
        none_of(&[("salt", salt.as_bytes()), ("salt's bytes", &raw)], held);
    }
    assert!(record["salt"]["cipher"].is_string());
    assert!(
        !in_the_file(&place, &salt),
        "the salt is in the store's file"
    );
    // The same salt after the refresh: the blinds of the other party come from it too.
    assert!(
        salt_and_record(&place, "hidden").0 == salt,
        "the salt changed"
    );
}

/// A store of an earlier version holds the salt in the clear. It is used as it is, and sealed
/// when the record is written again.
#[test]
fn a_salt_kept_in_the_clear_is_used_and_then_sealed() {
    let place = Place::new("older");
    place.run(&["keeper", "new", "--tier", "test"]);
    place.run(&["id", "new", "own"]);
    place.run(&["registry", "new", "own", "hidden", "--blindable"]);
    let (salt, mut record) = salt_and_record(&place, "hidden");
    record["salt"] = serde_json::json!(salt);
    let mut session = crate::keeper::open_with_keys(&place.global()).unwrap();
    session.put(crate::party::REGISTRY, "hidden", &record.to_string());
    // Such a store may have no key to seal to yet.
    session.remove(crate::party::SETTING, crate::codes::SEALED_TO);
    session.commit().unwrap();
    let (clear, record) = salt_and_record(&place, "hidden");
    assert!(record["salt"].is_string() && clear == salt);
    assert!(
        in_the_file(&place, &salt),
        "the search does not find a salt in the clear"
    );

    place.run(&["registry", "show", "hidden"]);
    place.run(&["registry", "refresh", "hidden"]);
    let (sealed, record) = salt_and_record(&place, "hidden");
    assert!(record["salt"]["cipher"].is_string() && sealed == salt);
}
