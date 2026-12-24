//! `openkeri salt`, `openkeri key` and `openkeri recovery`: keys made outside the keeper.
//!
//! A passkey's secret gives keys by HKDF under the stem `keri-passkey-v1`. A recovery code
//! gives one key under `keri-recovery-v1`, whose digest an identifier commits to as a next key
//! (`id new --next-digest`); the code then signs the exit rotation that moves the identifier to
//! new keys held elsewhere. Secrets and codes are read from files, as URL-safe Base64, so that
//! they never stand on a command line; none of these commands writes a secret.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::id::{resolve, send};
use crate::keeper::open_to_read;
use crate::log::bytes_of;
use crate::out::{lines, plain, print};
use crate::party;
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Salt {
    /// Make a random salt of 128 bits, for 'keeper new --salt'. Keep it secret: it makes
    /// every key of a keeper made with it.
    New,
}

#[derive(Subcommand)]
pub enum Key {
    /// The key a passkey's secret gives, by HKDF: its public key, its digest (to commit to
    /// with 'id new --next-digest' or 'id rotate --next-digest') and its path. The seed is not
    /// shown.
    Derive(Derive),
}

#[derive(Args)]
pub struct Derive {
    /// The file that holds the secret, as URL-safe Base64.
    #[arg(long, value_name = "F")]
    secret_file: PathBuf,
    /// The rotation the key is for: 0 for the first keys, 1 for the keys after the first
    /// rotation, and so on.
    #[arg(long, default_value_t = 0)]
    rotation: u64,
    /// The key's place among the keys of the derivation.
    #[arg(long, default_value_t = 0)]
    place: u64,
    /// The signing algorithm.
    #[arg(long, default_value = "ed25519",
        value_parser = ["ed25519", "secp256k1", "secp256r1", "ed448"])]
    algorithm: String,
    /// A key for a non-transferable identifier.
    #[arg(long)]
    non_transferable: bool,
    /// The stem of the derivation. Without it, keri-passkey-v1.
    #[arg(long)]
    stem: Option<String>,
}

#[derive(Subcommand)]
pub enum Recovery {
    /// The recovery key a code gives, and the digest an identifier commits to as a next key
    /// so that the code can rotate it: give the digest to 'id new --next-digest'.
    Key(RecoveryKey),
    /// Sign, with a recovery code, the exit rotation of an identifier whose next key is the
    /// code's: the identifier moves to the next keys given, held in another keeper. The
    /// rotation goes to the identifier's witnesses, as any rotation does. Needs no passcode.
    Rotate(RecoveryRotate),
}

#[derive(Args)]
pub struct RecoveryKey {
    /// The file that holds the recovery code, as URL-safe Base64.
    #[arg(long, value_name = "F")]
    code_file: PathBuf,
}

#[derive(Args)]
pub struct RecoveryRotate {
    /// The identifier's alias or prefix.
    name: String,
    /// The file that holds the recovery code, as URL-safe Base64.
    #[arg(long, value_name = "F")]
    code_file: PathBuf,
    /// The digest of a next key of the new keeper. Repeat for more than one.
    #[arg(long = "next", value_name = "D", required = true)]
    next: Vec<String>,
    /// The next threshold. Without it, a majority of the next keys.
    #[arg(long)]
    next_threshold: Option<String>,
    #[command(flatten)]
    spreading: crate::id::Spreading,
}

pub fn run_salt(command: Salt, global: &Global) -> Result<()> {
    match command {
        Salt::New => {
            let made = party::call("salt.new", json!({}))?;
            print(global.json, made.take(), |a| {
                [Zeroizing::new(plain(&a["salt"])).as_str(), "\n"].concat()
            });
            Ok(())
        }
    }
}

pub fn run_key(command: Key, global: &Global) -> Result<()> {
    match command {
        Key::Derive(c) => derive(c, global),
    }
}

pub fn run_recovery(command: Recovery, global: &Global) -> Result<()> {
    match command {
        Recovery::Key(c) => recovery_key(c, global),
        Recovery::Rotate(c) => recovery_rotate(c, global),
    }
}

/// The secret a file holds: its text, which the library reads as Base64, white space left out.
pub fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .or_else(|e| fail(format!("could not read {}: {e}", path.display())))?,
    );
    if text.trim().is_empty() {
        return fail(format!("{} is empty", path.display()));
    }
    Ok(Zeroizing::new(text.trim().to_string()))
}

fn derive(c: Derive, global: &Global) -> Result<()> {
    let secret = secret(&c.secret_file)?;
    let mut args = json!({
        "secret": secret.as_str(),
        "ridx": c.rotation,
        "kidx": c.place,
        "algorithm": c.algorithm,
        "transferable": !c.non_transferable,
    });
    if let Some(stem) = &c.stem {
        args["stem"] = json!(stem);
    }
    let made = party::call("keep.derive", args)?;
    let mut answer = Map::new();
    for field in ["key", "digest", "path"] {
        answer.insert(field.into(), made[field].clone());
    }
    print(global.json, answer, |a| {
        lines(&[
            ("key", plain(&a["key"])),
            ("digest", plain(&a["digest"])),
            ("path", plain(&a["path"])),
        ])
    });
    Ok(())
}

fn recovery_key(c: RecoveryKey, global: &Global) -> Result<()> {
    let secret = secret(&c.code_file)?;
    let made = party::call("recovery.key", json!({ "secret": secret.as_str() }))?;
    let mut answer = Map::new();
    for field in ["key", "digest"] {
        answer.insert(field.into(), made[field].clone());
    }
    print(global.json, answer, |a| {
        lines(&[("key", plain(&a["key"])), ("digest", plain(&a["digest"]))])
    });
    Ok(())
}

fn recovery_rotate(c: RecoveryRotate, global: &Global) -> Result<()> {
    let secret = secret(&c.code_file)?;
    let mut session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let log = session.call("party.log", json!({ "pre": pre }))?;
    if bytes_of(&log["stream"])?.is_empty() {
        return fail(format!("the controller holds no events of '{}'", c.name));
    }
    let mut args = json!({
        "secret": secret.as_str(),
        "kel": log["stream"],
        "pre": pre,
        "next": c.next,
    });
    if let Some(threshold) = &c.next_threshold {
        args["next_threshold"] = crate::id::threshold(Some(threshold), c.next.len() as u64)?;
    }
    let made = party::call("recovery.rotate", args)?;
    let witnessed = made["witnesses"].as_array().is_some_and(|w| !w.is_empty());
    let sent = send(
        &mut session,
        &made["message"],
        witnessed,
        Duration::from_secs(c.spreading.wait),
    )?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), made["sn"].clone());
    answer.insert("keys".into(), json!([made["key"]]));
    answer.insert("next".into(), json!(c.next));
    answer.insert("witnesses".into(), made["witnesses"].clone());
    answer.extend(sent);
    print(global.json, answer, crate::id::event_lines);
    Ok(())
}

/// The digests given with `--next-digest`, checked to be digests.
pub fn digests(given: &[String]) -> Result<Vec<Value>> {
    given
        .iter()
        .map(|d| match openkeri::cesr::decode(d) {
            Ok((code, _)) if openkeri::digest::code_of(code).is_some() => Ok(json!(d)),
            _ => fail(format!("'{d}' is not the digest of a key")),
        })
        .collect()
}
