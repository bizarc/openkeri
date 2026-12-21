//! `openkeri keeper`: the keys. One salt makes every key, by keripy's derivation; every salt and
//! seed is sealed at rest to a key the passcode gives, which is never stored.

use std::io::IsTerminal;

use clap::{Args, Subcommand};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::out::{lines, plain, print};
use crate::party::{self, Keys, Session, SETTING};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Keeper {
    /// Make the keeper of a new store. Its keys come from one salt, made at random unless
    /// --salt is given, and its secrets are sealed under a passcode of 21 characters or more.
    New(New),
    /// Show the keeper: whether it is sealed, its cost tier, and the identifiers it holds keys
    /// for. Needs no passcode.
    Show,
}

#[derive(Args)]
pub struct New {
    /// The salt, a qb64 salt of 128 bits ("0A..."). The same salt makes the same keys again,
    /// here or in keripy. Keep it secret.
    #[arg(long)]
    salt: Option<String>,
    /// The cost of stretching the salt and the passcode: low, med or high, as keripy's tiers,
    /// or test, which barely stretches them and is for tests alone.
    #[arg(long, default_value = "low", value_parser = ["low", "med", "high", "test"])]
    tier: String,
    /// Keep the secrets in the clear, with no passcode. Only for tests and throwaway stores.
    #[arg(long)]
    no_passcode: bool,
}

pub fn run(command: Keeper, global: &Global) -> Result<()> {
    match command {
        Keeper::New(new) => make(new, global),
        Keeper::Show => show(global),
    }
}

/// The passcode, from the file named, the variable, or the terminal.
fn passcode(global: &Global, prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(path) = &global.passcode_file {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .or_else(|e| fail(format!("could not read {}: {e}", path.display())))?,
        );
        return Ok(Zeroizing::new(
            text.lines().next().unwrap_or("").to_string(),
        ));
    }
    if let Ok(code) = std::env::var("OPENKERI_PASSCODE") {
        return Ok(Zeroizing::new(code));
    }
    if !std::io::stdin().is_terminal() {
        return fail("the keeper needs its passcode: give --passcode-file or OPENKERI_PASSCODE");
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .or_else(|e| fail(format!("could not read the passcode: {e}")))
}

/// The seed a passcode gives, at the tier the keeper was made with.
fn passcode_seed(code: &str, tier: &str) -> Result<Zeroizing<String>> {
    let made = party::call("keep.passcode", json!({ "passcode": code, "tier": tier }))?;
    Ok(Zeroizing::new(
        made.get("seed")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    ))
}

/// Opens the controller with its keeper, asking for the passcode where the keeper is sealed.
pub fn open_with_keys(global: &Global) -> Result<Session> {
    let file = party::open_file(&global.store)?;
    if party::stored_keeper(&file)?.is_none() {
        return fail(format!(
            "the store {} has no keeper: make one with 'openkeri keeper new'",
            global.store.display()
        ));
    }
    let seed = match party::sealed(&file)? {
        true => {
            let tier = party::setting(&file, "tier")?.unwrap_or_else(|| "low".into());
            let code = passcode(global, "Passcode: ")?;
            Some(passcode_seed(&code, &tier)?)
        }
        false => None,
    };
    Session::open(file, Keys::With(seed)).map_err(|e| match e.0.contains("seed") {
        true => crate::Error("the passcode does not open the keeper".into()),
        false => e,
    })
}

/// Opens the controller to read: the keeper stays shut, and no passcode is asked for.
pub fn open_to_read(global: &Global) -> Result<Session> {
    let file = party::open_file(&global.store)?;
    Session::open(file, Keys::Without)
}

fn make(new: New, global: &Global) -> Result<()> {
    let file = party::open_file(&global.store)?;
    if party::stored_keeper(&file)?.is_some() {
        return fail(format!(
            "the store {} already has a keeper",
            global.store.display()
        ));
    }
    let seed = match new.no_passcode {
        true => None,
        false => {
            let code = passcode(global, "New passcode (21 characters or more): ")?;
            if global.passcode_file.is_none()
                && std::env::var("OPENKERI_PASSCODE").is_err()
                && *passcode(global, "Again: ")? != *code
            {
                return fail("the two passcodes differ");
            }
            Some(passcode_seed(&code, &new.tier)?)
        }
    };
    let mut session = Session::open(file, Keys::With(None))?;
    let mut args = json!({ "tier": new.tier });
    if let Some(salt) = &new.salt {
        args["salt"] = json!(salt);
    }
    if let Some(seed) = &seed {
        args["keeper_seed"] = json!(seed.as_str());
    }
    let made = session.call("party.keeper", args)?;
    session.put(SETTING, "tier", &new.tier);
    session.commit()?;
    let mut answer = made;
    answer.insert("sealed".into(), json!(seed.is_some()));
    if seed.is_none() {
        answer.insert("aeid".into(), Value::Null);
    }
    answer.insert("tier".into(), json!(new.tier));
    answer.insert("store".into(), json!(global.store.display().to_string()));
    print(global.json, answer, |a| {
        lines(&[
            ("store", plain(&a["store"])),
            ("sealed", plain(&a["sealed"])),
            ("tier", plain(&a["tier"])),
            ("aeid", plain(&a["aeid"])),
        ])
    });
    Ok(())
}

fn show(global: &Global) -> Result<()> {
    let file = party::open_file(&global.store)?;
    let Some(stored) = party::stored_keeper(&file)? else {
        return fail(format!(
            "the store {} has no keeper: make one with 'openkeri keeper new'",
            global.store.display()
        ));
    };
    let aeid = stored["aeid"].as_str().unwrap_or_default().to_string();
    let held: Vec<String> = stored["prefixes"]
        .as_object()
        .map(|p| p.keys().cloned().collect())
        .unwrap_or_default();
    let mut answer = serde_json::Map::new();
    answer.insert("store".into(), json!(global.store.display().to_string()));
    answer.insert("sealed".into(), json!(!aeid.is_empty()));
    answer.insert("aeid".into(), json!((!aeid.is_empty()).then_some(aeid)));
    answer.insert("tier".into(), stored["tier"].clone());
    answer.insert("identifiers".into(), json!(held));
    print(global.json, answer, |a| {
        lines(&[
            ("store", plain(&a["store"])),
            ("sealed", plain(&a["sealed"])),
            ("tier", plain(&a["tier"])),
            ("aeid", plain(&a["aeid"])),
            ("identifiers", plain(&a["identifiers"])),
        ])
    });
    Ok(())
}
